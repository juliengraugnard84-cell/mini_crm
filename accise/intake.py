"""Private original storage and bounded admission. Never unpack paths to disk."""
import hashlib
from io import BytesIO
from pathlib import Path
import re
import stat
import struct
from uuid import uuid4
from zipfile import BadZipFile, ZipFile, ZIP_STORED, ZIP_DEFLATED

MB = 1024 * 1024
MAX_FILE = 50 * MB
MAX_FILES = 300
MAX_EXPANDED = 200 * MB
FORMATS = {'pdf','xlsx','xls','png','jpg','jpeg','csv','zip'}


class InvalidFile(ValueError):
    pass


def filename(name, member=False):
    if (not name or len(name)>300 or re.search(r'[\x00-\x1f\x7f:\\]', name)
            or any(part in ('','.','..') for part in name.split('/'))
            or (not member and '/' in name)):
        raise InvalidFile('Nom ou chemin de fichier interdit.')
    ext = name.rsplit('.',1)[-1].lower()
    if '.' not in name or ext not in FORMATS or (member and ext == 'zip'):
        raise InvalidFile('Format non accepté ou archive imbriquée.')
    return ext


def inventory(archive, spreadsheet=False):
    entries = archive.infolist()
    if not entries or len(entries) > (1500 if spreadsheet else MAX_FILES):
        raise InvalidFile('Archive vide ou trop de fichiers dans le lot.')
    result, seen, size = [], set(), 0
    for entry in entries:
        name = entry.filename.rstrip('/')
        parts = name.split('/')
        mode = stat.S_IFMT(entry.external_attr >> 16)
        if (entry.orig_filename != entry.filename or re.search(r'[\x00-\x1f:\\]',name)
                or any(p in ('.','..','') for p in parts) or len(name)>300
                or name.casefold() in seen or entry.flag_bits & 1
                or mode not in (0,stat.S_IFDIR,stat.S_IFREG)
                or entry.compress_type not in (ZIP_STORED, ZIP_DEFLATED)):
            raise InvalidFile('Archive refusée (chemin, lien, chiffrement ou format interdit).')
        seen.add(name.casefold())
        if entry.is_dir():
            continue
        size += entry.file_size
        if (entry.file_size > MAX_FILE or size > (64*MB if spreadsheet else MAX_EXPANDED)
                or entry.file_size > 200*max(1,entry.compress_size)):
            raise InvalidFile('Limites de décompression dépassées.')
        if spreadsheet:
            if name.lower().endswith(('.bin','.exe','.vbs')):
                raise InvalidFile('Classeur avec contenu actif refusé.')
        else:
            filename(name, True)
            if not entry.file_size:
                raise InvalidFile('Un fichier de l’archive est vide.')
        result.append(entry)
    if not result or (spreadsheet and not {'[content_types].xml','xl/workbook.xml'} <= seen):
        raise InvalidFile('Archive ou classeur invalide.')
    return result


def validate(data, ext):
    if not data or len(data)>MAX_FILE:
        raise InvalidFile('Document vide ou trop volumineux.')
    if ext in ('zip','xlsx'):
        # Bound central directory allocation before ZipFile builds its list of objects.
        end = data.rfind(b'PK\x05\x06',max(0,len(data)-65557))
        if end<0 or end+22>len(data):
            raise InvalidFile('Fin d’archive absente.')
        count, directory_size, offset = struct.unpack_from('<HII',data,end+10)
        if (count>1500 or directory_size>2*MB or offset+directory_size!=end
                or data.count(b'PK\x01\x02',offset,end)>1500):
            raise InvalidFile('Répertoire ZIP invalide ou trop volumineux.')
        try:
            with ZipFile(BytesIO(data)) as archive:
                entries = inventory(archive, ext=='xlsx')
                return len(entries) if ext=='zip' else 0
        except (BadZipFile, UnicodeError, NotImplementedError):
            raise InvalidFile('Archive ou classeur endommagé.') from None
    signatures = {'pdf':b'%PDF-', 'png':b'\x89PNG\r\n\x1a\n', 'jpg':b'\xff\xd8\xff',
                  'jpeg':b'\xff\xd8\xff', 'xls':b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'}
    if ext=='csv':
        if b'\0' in data or data.startswith((b'MZ',b'%PDF-',b'PK\x03\x04')):
            raise InvalidFile('Le CSV doit être un fichier texte.')
    elif ext not in signatures or not data.startswith(signatures[ext]):
        raise InvalidFile('Le contenu ne correspond pas au format annoncé.')
    return 0


def digest(data):
    return hashlib.sha256(data).hexdigest()


def store(crm, case_id, data, ext):
    key = f'accise/{case_id}/originaux/{uuid4().hex}.{ext}'
    if crm.LOCAL_MODE:
        path = Path(crm.local_storage_path(key))
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('xb') as f:
            f.write(data)
    else:
        crm.s3_upload_fileobj(BytesIO(data),crm.AWS_BUCKET,key)
    return key


def read(crm, doc):
    key = doc['cle']
    if not re.fullmatch(r'accise/%d/originaux/[0-9a-f]{32}\.[a-z]+' % doc['dossier_id'],key):
        raise InvalidFile('Référence de stockage invalide.')
    if crm.LOCAL_MODE:
        stream = Path(crm.local_storage_path(key)).open('rb')
    else:
        stream = crm.s3.get_object(Bucket=crm.AWS_BUCKET,Key=key)['Body']
    try:
        data = stream.read(MAX_FILE+1)
    finally:
        stream.close()
    if len(data)!=doc['taille'] or digest(data)!=doc['sha256']:
        raise InvalidFile('Intégrité de l’original non vérifiée.')
    return data

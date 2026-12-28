"""Isolated reader. Input on stdin, page text on stdout, no application import."""
import csv
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

MAX_PAGES = 250
MAX_TEXT = 1_500_000
MAX_PIXELS = 24_000_000


def ocr(image, sparse=False):
    if os.getenv('ACCISE_OCR_ENABLED','0').lower() not in ('1','true'):
        raise ValueError('OCR désactivé. Activez le moteur local puis relancez.')
    if os.getenv('ACCISE_OCR_ENGINE')=='tesserocr':
        try:
            from tesserocr import PyTessBaseAPI, PSM
            image.thumbnail((2600,2600))
            mode = PSM.SPARSE_TEXT if sparse else PSM.SINGLE_BLOCK
            with PyTessBaseAPI(path=os.environ['ACCISE_TESSDATA'],lang='fra',psm=mode) as api:
                api.SetImage(image.convert('L'))
                return api.GetUTF8Text().strip()
        except (ImportError,RuntimeError,OSError) as exc:
            raise ValueError('Lecture des scans indisponible. Vérifiez le moteur OCR français.') from exc
    binary = os.getenv('ACCISE_TESSERACT') or shutil.which('tesseract')
    if not binary and os.name=='nt':
        binary = r'C:\Program Files\Tesseract-OCR\tesseract.exe'
    if not binary or not Path(binary).is_file():
        raise ValueError('Tesseract indisponible sur cet hébergement.')
    image.thumbnail((2600,2600))
    buffer = BytesIO()
    image.convert('L').save(buffer,format='PNG')
    args = [binary,'stdin','stdout','-l','fra','--psm','11' if sparse else '6']
    directory = os.getenv('ACCISE_TESSDATA')
    if directory:
        args += ['--tessdata-dir',directory]
    result = subprocess.run(args,input=buffer.getvalue(),capture_output=True,timeout=22,
                            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if result.returncode:
        raise ValueError('OCR français indisponible ou image illisible.')
    return result.stdout.decode('utf8','replace').strip()


def read_scan(image):
    text = ocr(image)
    if text:
        return text
    low, high = image.convert('L').getextrema()
    if low != high:
        # A form with scattered fields may contain no single text block.
        return ocr(image, sparse=True)
    return text


def pdf_pages(data):
    import pypdfium2 as pdf
    with pdf.PdfDocument(data) as document:
        if not 0 < len(document) <= MAX_PAGES:
            raise ValueError('PDF vide ou limite de 250 pages dépassée.')
        for index in range(len(document)):
            page = document[index]
            try:
                textpage = page.get_textpage()
                content = textpage.get_text_bounded().strip()
                textpage.close()
                if len(content) >= 20:
                    yield 'pdf',content
                else:
                    width,height = page.get_size()
                    if min(width,height)<=0:
                        raise ValueError('Dimensions de page invalides.')
                    bitmap = page.render(scale=min(2.5,2400/max(width,height)))
                    try:
                        scan = read_scan(bitmap.to_pil())
                        yield 'ocr',scan or content
                    finally:
                        bitmap.close()
            finally:
                page.close()


def sheet(rows):
    out = StringIO()
    for i, row in enumerate(rows):
        if i >= 30000 or len(row)>512:
            raise ValueError('Tableau trop volumineux. Scindez le fichier.')
        out.write('\t'.join(str(v) if v is not None else '' for v in row)+'\n')
        if out.tell()>MAX_TEXT:
            raise ValueError('Classeur trop volumineux.')
    return out.getvalue()


def pages(data, ext):
    if ext=='pdf':
        yield from pdf_pages(data)
    elif ext in ('jpg','jpeg','png'):
        from PIL import Image, ImageOps
        with Image.open(BytesIO(data),formats=['JPEG','PNG']) as image:
            if image.width*image.height>MAX_PIXELS or getattr(image,'n_frames',1)>1:
                raise ValueError('Image trop grande ou animée.')
            yield 'ocr',read_scan(ImageOps.exif_transpose(image))
    elif ext=='csv':
        if len(data)>MAX_TEXT*4:
            raise ValueError('CSV trop volumineux.')
        try:
            content = data.decode('utf-8-sig')
        except UnicodeDecodeError:
            content = data.decode('cp1252')
        yield 'csv',sheet(csv.reader(StringIO(content),delimiter=';' if ';' in content else ','))
    elif ext=='xlsx':
        import defusedxml
        from openpyxl import load_workbook
        book = load_workbook(BytesIO(data),read_only=True,data_only=True,keep_links=False)
        try:
            for tab in book:
                yield 'xlsx',tab.title+'\n'+sheet(tab.values)
        finally:
            book.close()
    elif ext=='xls':
        import xlrd
        book = xlrd.open_workbook(file_contents=data,on_demand=True)
        try:
            for tab in book.sheets():
                yield 'xls',tab.name+'\n'+sheet(tab.row_values(i) for i in range(tab.nrows))
        finally:
            book.release_resources()


def extract(data, ext):
    result, total = [], 0
    for i,(method,content) in enumerate(pages(data,ext),1):
        content = content.replace('\x00','').strip()
        total += len(content)
        if i>MAX_PAGES or total>MAX_TEXT:
            raise ValueError('Document trop volumineux. Scindez-le avant de le réimporter.')
        result.append(dict(page=i,methode=method,texte=content))
    if not result or not total:
        raise ValueError('Aucun texte lisible. Vérifiez le document et son orientation.')
    return result


def preview(data, ext, page):
    from PIL import Image, ImageOps
    if ext in ('pdf','cerfa'):
        import pypdfium2 as pdfium
        doc = pdfium.PdfDocument(data)
        if ext=='cerfa':
            doc.init_forms()
        source = doc[page-1]
        scale = 1600/max(source.get_size())
        image = source.render(scale=scale).to_pil()
    elif ext in ('jpg','jpeg','png') and page==1:
        image = Image.open(BytesIO(data),formats=['JPEG','PNG'])
        if image.width*image.height>MAX_PIXELS or getattr(image,'n_frames',1)>1:
            raise ValueError('Image trop grande ou animée.')
        image = ImageOps.exif_transpose(image)
        image.thumbnail((1600,1600))
    else:
        raise ValueError('Aperçu indisponible.')
    image.convert('RGB').save(sys.stdout.buffer,format='PNG')


if __name__=='__main__':
    if sys.platform.startswith('linux'):
        import resource
        resource.setrlimit(resource.RLIMIT_AS,(768*1024**2,768*1024**2))
        resource.setrlimit(resource.RLIMIT_CPU,(80,80))
    try:
        if len(sys.argv)==3:
            preview(sys.stdin.buffer.read(),sys.argv[1],int(sys.argv[2]))
            sys.exit(0)
        result = dict(pages=extract(sys.stdin.buffer.read(),sys.argv[1]))
    except subprocess.TimeoutExpired:
        result = dict(error='Délai OCR dépassé. Scindez le document.')
    except ValueError as exc:
        # Never pass parser messages containing client text to logs.
        safe = exc.__traceback__
        while safe.tb_next:
            safe = safe.tb_next
        result = dict(error=str(exc) if safe.tb_frame.f_code.co_filename==__file__ else 'Données illisibles.')
    except Exception:
        result = dict(error='Lecture impossible. Vérifiez le format, la protection et les dépendances.')
    print(json.dumps(result,ensure_ascii=True))

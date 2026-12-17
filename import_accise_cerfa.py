"""Operator-run local import. No CRM content is sent to any endpoint."""
import argparse
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin

import psycopg2
import requests

import local_crm
from accise import cerfa_pdf as pdf

ROOT='https://www.impots.gouv.fr'
PAGES={
 'TIC':'3310-tic-sd/declaration-de-regularisation-de-laccise-sur-lelectricite-le-gaz-naturel-et',
 'ERA':'2040-tic-era-e-sd/etat-recapitulatif-annuel-des-quantites-delectricite-consommees',
 'VA':'2040-tic-va-e-sd/determination-de-la-valeur-ajoutee-au-sens-de-la-reglementation',
 'ATT':'2040-tic-att-e/attestation-permettant-de-recevoir-de-lelectricite-en-exemption-ou-taux-r'}


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links=[]

    def handle_starttag(self,tag,attrs):
        href=urljoin(ROOT,dict(attrs).get('href') or '')
        if tag=='a' and href.startswith(ROOT+'/sites/default/files/formulaires/') and href.endswith('.pdf'):
            self.links.append(href)


def public(url):
    response=requests.get(url,timeout=30,allow_redirects=False)
    if response.status_code!=200:
        raise ValueError('Adresse officielle à vérifier')
    return response.content


def run():
    parser=argparse.ArgumentParser()
    parser.add_argument('--local',action='store_true',required=True)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    folder=local_crm.STATE/'qa'
    folder.mkdir(exist_ok=True)
    if args.check:
        for kind,slug in PAGES.items():
            links=Links()
            links.feed(public(ROOT+'/formulaire/'+slug).decode('utf8',errors='replace'))
            urls=[u for u in links.links if '/'+slug.split('/')[0]+'/' in u]
            if not urls:
                print(kind,'Publication à contrôler manuellement')
                continue
            url=urls[0]
            raw=public(url)
            key=pdf.digest(raw)
            if key not in pdf.MAPPINGS:
                dest=folder/(key+'.pdf')
                if not dest.exists() and raw.startswith(b'%PDF-'):
                    dest.write_bytes(raw)
                print(kind,'Changement à examiner, inactif',url,key)
            else:
                print(kind,'Empreinte connue',url)
        return
    config=local_crm.load_config()
    local_crm.start_database(config)
    with psycopg2.connect(host='127.0.0.1',port=config['db_port'],dbname=config['db_name'],
                          user=config['db_user'],password=config['db_password']) as conn:
        with conn.cursor() as cur:
            for meta in pdf.TYPES.values():
                source=folder/Path(meta['url']).name
                blob=source.read_bytes() if source.exists() else public(meta['url'])
                if pdf.digest(blob)!=meta['digest']:
                    raise ValueError('Version différente. Import suspendu.')
                added=pdf.register(cur,meta,blob)
                print(meta['reference'],'ajout inactif' if added else 'déjà présent')
            cur.execute('SELECT count(*) FROM accise_modeles')
            print('Modèles',cur.fetchone()[0])
            cur.execute('SELECT count(*) FROM accise_revisions_modeles WHERE valide')
            print('Validations',cur.fetchone()[0])


if __name__=='__main__':
    run()

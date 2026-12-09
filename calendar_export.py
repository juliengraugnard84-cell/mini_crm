"""RFC 5545 text export from the permission-filtered planning event model."""
from datetime import date, datetime, timedelta, timezone


def text(value):
    return str(value or '').replace('\\','\\\\').replace('\r\n','\n').replace('\r','\n').replace('\n','\\n').replace(';','\\;').replace(',','\\,')


def fold(line):
    chunks, current = [], ''
    for char in line:
        if len((current+char).encode('utf-8')) > 75:
            chunks.append(current)
            current = ' '
        current += char
    return '\r\n'.join([*chunks,current])


def calendar_ics(events):
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    lines = ['BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//Aleo Conseils//CRM//FR','CALSCALE:GREGORIAN',
             'X-WR-CALNAME:Agenda Aleo Conseils','X-WR-TIMEZONE:Europe/Paris',
             'BEGIN:VTIMEZONE','TZID:Europe/Paris','BEGIN:DAYLIGHT','DTSTART:19700329T020000',
             'RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU','TZOFFSETFROM:+0100','TZOFFSETTO:+0200',
             'END:DAYLIGHT','BEGIN:STANDARD','DTSTART:19701025T030000',
             'RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU','TZOFFSETFROM:+0200','TZOFFSETTO:+0100',
             'END:STANDARD','END:VTIMEZONE']
    for event in events:
        if not event.get('start'):
            continue
        props = event.get('extendedProps') or {}
        lines += ['BEGIN:VEVENT', 'UID:'+text(str(event['id'])+'@crm.aleo-conseils'),'DTSTAMP:'+stamp,
                  'SUMMARY:'+text(event.get('title'))]
        if event.get('allDay') or len(event['start']) == 10:
            start = date.fromisoformat(event['start'][:10])
            end = date.fromisoformat(event['end'][:10]) if event.get('end') else start+timedelta(days=1)
            lines += ['DTSTART;VALUE=DATE:'+start.strftime('%Y%m%d'),'DTEND;VALUE=DATE:'+end.strftime('%Y%m%d')]
        else:
            for key, label in [('start','DTSTART'),('end','DTEND')]:
                if event.get(key):
                    moment = datetime.fromisoformat(event[key])
                    if moment.tzinfo:
                        lines.append(label+':'+moment.astimezone(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
                    else:
                        lines.append(label+';TZID=Europe/Paris:'+moment.strftime('%Y%m%dT%H%M%S'))
        lines += ['DESCRIPTION:'+text(props.get('description')), 'LOCATION:'+text(props.get('location')),
                  'STATUS:'+('CANCELLED' if props.get('status')=='cancelled' else 'CONFIRMED'),'END:VEVENT']
    return ('\r\n'.join(fold(line) for line in [*lines,'END:VCALENDAR'])+'\r\n').encode('utf-8')

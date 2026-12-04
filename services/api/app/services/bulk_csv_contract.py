"""Pure UTF-8 CSV validation shared by upload and background provisioning."""
import csv
import io
import ipaddress
import os
from app.services import single_user_contract as contract
from app.services.single_user_limits import POLICY_RULE_LIMIT
from app.services.vpn_connection import failover_endpoint, parse_connection

LEGACY_HEADERS=['S.No.','Username','VPN IP Address','Actual Username','Email ID','Client Access Network','Remark']
HEADERS=[*LEGACY_HEADERS[:-1], 'VPN Connection', LEGACY_HEADERS[-1]]
MAX_ROWS=5000
MAX_BYTES=10*1024*1024


class CsvValidationError(ValueError):
    def __init__(self,errors,total=0):
        self.errors=errors
        self.total=total
        super().__init__(errors[0] if errors else 'Invalid CSV')


def parse_csv_connection(value):
    direct = os.getenv('SECUREVPN_DIRECT_ENDPOINT', '').rpartition(':')[0]
    if direct and value.lower() == direct.lower():
        return 'airtel'
    relay = failover_endpoint()
    if relay and value == relay.rsplit(':', 1)[0]:
        return 'failover'
    try:
        return parse_connection(value)
    except contract.ValidationError as exc:
        raise ValueError('Enter the configured Direct or Failover host, Direct, Failover, or leave the field blank.') from exc


def parse_file(content,filename):
    if not isinstance(content,bytes) or not content or len(content)>MAX_BYTES:
        raise CsvValidationError(['Upload a non-empty CSV file no larger than 10 MB.'])
    if not filename.lower().endswith('.csv'):
        raise CsvValidationError(['Upload a .csv file.'])
    try:
        text=content.decode('utf-8-sig')
        if '\x00' in text:
            raise ValueError('NUL')
        records=[row for row in csv.reader(io.StringIO(text,newline=''),strict=True) if any(cell.strip() for cell in row)]
    except (UnicodeError,csv.Error,ValueError):
        raise CsvValidationError(['CSV must use UTF-8 encoding and correctly quoted fields.']) from None
    headers = [cell.strip() for cell in records[0]] if records else []
    if headers not in (HEADERS, LEGACY_HEADERS):
        raise CsvValidationError(['CSV headers must match the current or previous downloaded template.'])
    rows=records[1:]
    if not rows:
        raise CsvValidationError(['The CSV has no user rows.'])
    if len(rows)>MAX_ROWS:
        raise CsvValidationError(['User limit exceeded. Maximum 5000 users. Please correct the file and upload it again.'],len(rows))
    result=[];errors=[];serials=set();names=set();addresses=set()
    for number,raw in enumerate(rows,2):
        try:
            if len(raw)!=len(headers):
                raise ValueError(f'Expected {len(headers)} columns; put quotes around multiple client access networks.')
            serial,name,ip,actual,email,access,*connection_and_remark=[cell.strip() for cell in raw]
            remark = connection_and_remark[-1]
            connection = parse_csv_connection(connection_and_remark[0]) if headers == HEADERS else 'airtel'
            if not serial.isascii() or not serial.isdigit() or int(serial)<1 or int(serial) in serials:
                raise ValueError('S.No. must be a unique positive integer.')
            if name.lower() in names:
                raise ValueError('Username is duplicated in the CSV.')
            if ip in addresses:
                raise ValueError('VPN IP Address is duplicated in the CSV.')
            if not access:
                raise ValueError('Client Access Network is mandatory.')
            import re
            routes=list(dict.fromkeys(re.split(r'[\s,;]+',access)))
            routes=[str(ipaddress.ip_network(value,strict=False)) for value in routes if value]
            rules=[dict(priority=100+i,destination_type='cidr',destination_value=value,protocol='any',
                        port_start=None,port_end=None,action='allow',enabled=True) for i,value in enumerate(routes)]
            payload={'username':name,'ip_address':ip,'policy':{'policy_name':'Bulk Split Tunnel','tunnel_mode':'split',
                'default_action':'drop','client_allowed_ips':routes,'rules':rules}}
            for key,value in [('actual_username',actual),('email_id',email),('remark',remark)]:
                if value:payload[key]=value
            normalized=contract.request(payload,POLICY_RULE_LIMIT)
            if connection == 'failover':
                payload['vpn_connection'] = connection
            # Reuse the exact backend/controller contract before storing any rows.
            serials.add(int(serial));names.add(name.lower());addresses.add(normalized['ip_address'])
            result.append({'number':number,'fields':raw,'payload':payload,'username':normalized['username'],
                           'ip_address':normalized['ip_address']})
        except (ValueError,TypeError) as exc:
            if len(errors)<100:errors.append(f'Row {number}: {exc}')
    if errors:raise CsvValidationError(errors,len(rows))
    return result

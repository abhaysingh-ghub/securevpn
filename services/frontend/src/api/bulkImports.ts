import { apiRequest,apiFile } from './http'

export const csvHeaders=['S.No.','Username','VPN IP Address','Actual Username','Email ID','Client Access Network','VPN Connection','Remark']

export function connectionPreview(row: string[]): string[] {
  if (row.length === csvHeaders.length - 1) return [...row.slice(0, -1), 'Airtel', row[row.length - 1]]
  if (row.length !== csvHeaders.length) return row
  const choice = row[6].trim().toLowerCase()
  const connection = choice === 'failover' ? 'Failover' : !choice || choice === 'airtel' ? 'Airtel' : row[6]
  return [...row.slice(0, 6), connection, row[7]]
}
export type BulkBatch={id:string;filename:string;total:number;action:'create'|'delete'|null;status:string;send_mail:boolean;mail_paused:boolean;detail:string|null;created_at:string;created:number;failed:number;deleted:number;configs:number;no_email:number;mail_total:number;mail_accepted:number;mail_failed:number;mail_review:number;mail_cancelled:number}
export type BulkDetail={batch:BulkBatch;rows:{fields:string[];state:string;error:string|null;job_status:string|null;deleted:boolean}[];offset:number;page_size:number}
export const getBulkMetadata=()=>apiRequest<{headers:string[];sample:string[][];maximum:number}>('/api/v1/bulk-imports/metadata')
export const getBulkHistory=(offset=0)=>apiRequest<{items:BulkBatch[]}>(`/api/v1/bulk-imports/batches?offset=${offset}`)
export const getBulkDetail=(id:string)=>apiRequest<BulkDetail>(`/api/v1/bulk-imports/batches/${id}`)
export function uploadBulkCsv(file:File){const form=new FormData();form.append('file',file);return apiRequest<{id:string;total:number;maximum:number}>('/api/v1/bulk-imports/upload',{method:'POST',body:form})}
export const submitBulk=(id:string,action:'create'|'delete',sendMail:boolean,count:number)=>apiRequest<{id:string;status:string}>(`/api/v1/bulk-imports/batches/${id}/submit`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,send_mail:sendMail,confirm_count:count})})
export const pauseBulkMail=(id:string,paused:boolean)=>apiRequest(`/api/v1/bulk-imports/batches/${id}/mail-pause`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({paused})})
export const downloadBulkZip=(id:string)=>apiFile(`/api/v1/bulk-imports/batches/${id}/zip`,'POST')

export function parseCsvPreview(text:string):string[][]{
  text=text.replace(/^\uFEFF/,'');const records:string[][]=[];let row:string[]=[],cell='',quoted=false
  for(let index=0;index<text.length;index++){
    const c=text[index]
    if(c==='"'){if(quoted&&text[index+1]==='"'){cell+='"';index++}else if(quoted)quoted=false;else if(cell==='')quoted=true;else throw new Error('Unexpected quote in CSV field.')}
    else if(c===','&&!quoted){row.push(cell);cell=''}
    else if((c==='\n'||c==='\r')&&!quoted){if(c==='\r'&&text[index+1]==='\n')index++;row.push(cell);records.push(row);row=[];cell=''}
    else cell+=c
  }
  if(quoted)throw new Error('A quoted CSV field is not closed.')
  if(cell!==''||row.length){row.push(cell);records.push(row)}
  return records.filter(record=>record.some(value=>value.trim()!==''))
}

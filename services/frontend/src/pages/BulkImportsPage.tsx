import {useEffect,useRef,useState} from 'react'
import {useQuery,useQueryClient} from '@tanstack/react-query'
import {useCurrentUser} from '../auth/useCurrentUser'
import {ApiError} from '../api/http'
import {csvHeaders,connectionPreview,getBulkMetadata,getBulkHistory,getBulkDetail,uploadBulkCsv,submitBulk,pauseBulkMail,downloadBulkZip,parseCsvPreview} from '../api/bulkImports'

import { useAppReloadGuard } from '../hooks/useAppReloadGuard'

const panel='min-w-0 rounded-lg border border-edge bg-panel p-4'
const button='inline-flex min-h-9 items-center justify-center rounded-md border border-edge bg-raise px-3 py-2 text-sm text-accent transition hover:border-accent/50 disabled:cursor-not-allowed disabled:opacity-50'
const primary=button.replace('border-edge bg-raise','border-action bg-action').replace('text-accent','text-white')+' hover:bg-action/90'
const input='w-full rounded-md border border-edge bg-base px-3 py-2 text-sm text-ink'
const terminal=['completed','partial_failed','failed','cancelled']
const completionNoticeMs = 5000

function errorText(error:unknown):string[]{
  if(error instanceof ApiError){
    const detail=(error.body as {detail?:unknown}|null)?.detail
    if(detail&&typeof detail==='object'&&'errors'in detail&&Array.isArray(detail.errors))return detail.errors.map(String)
    return [error.detail]
  }
  return [error instanceof Error?error.message:'The operation could not be completed.']
}

function CsvTable({rows,headers=csvHeaders}:{rows:string[][];headers?:string[]}){
  return <div className="overflow-x-auto"><table className="w-full min-w-[700px] table-fixed text-left text-xs"><thead><tr>{headers.map((heading,index)=><th key={heading} className={`border-b border-edge bg-raise p-2 align-top font-medium ${index===0?'w-12':''}`}>{heading}</th>)}</tr></thead><tbody>{rows.map((row,index)=><tr key={index}>{headers.map((_,column)=><td key={column} className="break-words border-b border-edge px-2 py-3 align-top">{row[column]??''}</td>)}</tr>)}</tbody></table></div>
}

export function BulkImportsPage(){
  const user=useCurrentUser();const permissions=user.data?.user.permissions??[]
  const canView=permissions.includes('vpn_user.view'),canCreate=permissions.includes('vpn_user.bulk_create'),canDelete=permissions.includes('vpn_user.bulk_delete'),canMail=permissions.includes('peer.download_config')
  const client=useQueryClient()
  const metadata=useQuery({queryKey:['bulk-import-metadata'],queryFn:getBulkMetadata,enabled:canView})
  const [historyOffset,setHistoryOffset]=useState(0)
  const history=useQuery({queryKey:['bulk-history',historyOffset],queryFn:()=>getBulkHistory(historyOffset),enabled:canView,refetchInterval:5000})
  const [selectedId,setSelectedId]=useState<string>('')
  const [submittedId, setSubmittedId] = useState('')
  const submitted = Boolean(submittedId)
  const visibleId = selectedId || submittedId
  const details=useQuery({queryKey:['bulk-detail',visibleId],queryFn:()=>getBulkDetail(visibleId),enabled:canView&&Boolean(visibleId),refetchInterval:5000})
  const submittedDetails=useQuery({queryKey:['bulk-detail',submittedId],queryFn:()=>getBulkDetail(submittedId),
    enabled:canView&&submitted&&submittedId!==visibleId,refetchInterval:5000})
  const batch=details.data?.batch
  const submittedBatch = submittedId === visibleId ? batch : submittedDetails.data?.batch
  const completedAction = submittedBatch?.id === submittedId && submittedBatch.status === 'completed'
    && submittedBatch.failed === 0
    && (!submittedBatch.send_mail || submittedBatch.mail_accepted === submittedBatch.mail_total)
    ? submittedBatch.action : null
  const [fileName,setFileName]=useState(''),[rows,setRows]=useState<string[][]>([]),[page,setPage]=useState(0)
  const [uploadId,setUploadId]=useState<string|null>(null)
  const [busy,setBusy]=useState(false),[uploading,setUploading]=useState(false),[sendMail,setSendMail]=useState(false)
  const [chooseAction,setChooseAction]=useState(false),[errors,setErrors]=useState<string[]>([]),[toast,setToast]=useState<string|null>(null)
  const [zipBusy,setZipBusy]=useState(false),[pausing,setPausing]=useState(false)
  const lock=useRef(false),uploadVersion=useRef(0)
  const fileInput=useRef<HTMLInputElement>(null)
  useAppReloadGuard(uploading || busy || zipBusy || pausing || (!submitted && rows.length>0),
    'A bulk upload or action is open. Finish it or leave this page, then click Refresh again.')
  useEffect(()=>{if(!toast)return;const timer=window.setTimeout(()=>setToast(null),5000);return()=>window.clearTimeout(timer)},[toast])
  useEffect(() => {
    if (!completedAction || busy) return
    const version = uploadVersion.current
    const timer = window.setTimeout(() => {
      if (uploadVersion.current !== version) return
      setSubmittedId('')
      setUploadId(null)
      setFileName('')
      if(fileInput.current)fileInput.current.value=''
      setRows([])
      setPage(0)
      setSendMail(false)
      setChooseAction(false)
      setErrors([])
      setToast(null)
    }, completionNoticeMs)
    return () => window.clearTimeout(timer)
  }, [completedAction, busy])

  function removeUpload(){
    if(busy || submitted)return
    ++uploadVersion.current
    if(fileInput.current)fileInput.current.value=''
    setFileName('');setUploadId(null);setRows([]);setPage(0);setUploading(false)
    setChooseAction(false);setErrors([]);setToast(null)
  }

  async function upload(file:File){
    const version=++uploadVersion.current
    setSelectedId('');setFileName(file.name);setUploadId(null);setSubmittedId('');setChooseAction(false);setErrors([]);setToast(null);setRows([]);setPage(0);setUploading(true)
    try{
      if(!file.name.toLowerCase().endsWith('.csv'))throw new Error('Upload a .csv file.')
      if(file.size>10*1024*1024)throw new Error('The CSV file must not exceed 10 MB.')
      const parsed=parseCsvPreview(await file.text());if(version!==uploadVersion.current)return
      setRows(parsed.slice(1).map(connectionPreview))
      const result=await uploadBulkCsv(file);if(version!==uploadVersion.current)return
      setUploadId(result.id);setToast('Uploaded file is in the correct format. Proceed to bulk user creation or deletion.')
      await client.invalidateQueries({queryKey:['bulk-history']})
    }catch(error){if(version===uploadVersion.current)setErrors(errorText(error))}
    finally{if(version===uploadVersion.current)setUploading(false)}
  }

  async function run(action:'create'|'delete'){
    if(!uploadId||lock.current||submitted)return
    if(action==='delete'&&!window.confirm(`Delete exactly ${rows.length} matching VPN users from ${fileName}? VPN access will be revoked and pending mail cancelled. The server will verify every Username and VPN IP before queuing deletion.`))return
    lock.current=true;setBusy(true);setErrors([]);setChooseAction(false)
    try{
      const result=await submitBulk(uploadId,action,action==='create'&&sendMail&&canMail,rows.length)
      setSubmittedId(result.id);setSelectedId('');setHistoryOffset(0)
      setToast(`${action==='create'?'Creation':'Deletion'} queued for ${rows.length} users. Progress is shown in batch history.`)
      await client.invalidateQueries({queryKey:['bulk-history']});await client.invalidateQueries({queryKey:['bulk-detail']})
      await client.invalidateQueries({queryKey:['vpn-users']})
    }catch(error){setErrors(errorText(error))}
    finally{setBusy(false);lock.current=false}
  }

  async function zip(){
    if(!batch||zipBusy)return;setZipBusy(true);setErrors([])
    try{const download=await downloadBulkZip(batch.id);const url=URL.createObjectURL(download.blob);const link=document.createElement('a');link.href=url;link.download=download.filename;document.body.append(link);link.click();link.remove();window.setTimeout(()=>URL.revokeObjectURL(url),60000);setToast('The batch configuration ZIP download has started.')}
    catch(error){setErrors(errorText(error))}finally{setZipBusy(false)}
  }

  async function pause(){if(!batch||pausing)return;setPausing(true);try{await pauseBulkMail(batch.id,!batch.mail_paused);await client.invalidateQueries({queryKey:['bulk-detail',batch.id]})}catch(error){setErrors(errorText(error))}finally{setPausing(false)}}

  if(!canView)return <p role="alert" className="text-danger">Your account cannot view bulk imports.</p>
  const mailWaiting=batch?Math.max(0,batch.mail_total-batch.mail_accepted-batch.mail_failed-batch.mail_review-batch.mail_cancelled):0
  const mailPercent=batch?.mail_total?Math.round(batch.mail_accepted/batch.mail_total*100):0
  const historyItems=history.data?.items??[]
  const activityCount=batch?(batch.action==='delete'?batch.deleted:batch.created)+batch.failed:0

  return <div className="space-y-4 text-ink">
    <div className="flex justify-end"><p className="text-sm font-medium">Maximum per file: 5000</p></div>
    <div className="grid gap-4 xl:grid-cols-[1.7fr_1fr]">
      <section className={panel}><h2 className="mb-4 font-mono text-base font-semibold text-ink">1 · CSV Format Reference</h2>{metadata.data?<CsvTable rows={metadata.data.sample} headers={metadata.data.headers}/>:<p className="text-sm text-mute">{metadata.isError?'Unable to load the sample. Refresh to try again.':'Loading template…'}</p>}<div className="mt-5 space-y-3 text-xs text-dim"><p><strong className="text-ink">Mandatory:</strong> S.No., Username, VPN IP Address, Client Access Network.</p><p><strong className="text-ink">Optional:</strong> Actual Username, Email ID, VPN Connection, Remark.</p><p>For VPN Connection, enter <code>Direct</code> or leave the field blank.</p><p>Replace X in the sample IP with an available address. Put quotes around multiple networks, for example <code>"10.50.0.0/24, 10.51.0.0/24"</code>.</p></div></section>
      <div className="space-y-4"><section className={panel}><h2 className="mb-3 font-mono text-base font-semibold text-ink">2 · Download Creation Sheet</h2><a href="/api/v1/bulk-imports/template" className={primary}>Download CSV template</a><p className="mt-2 break-all text-xs text-mute">ZerohackVPN_Client_Creation_Sheet.csv</p></section>
      <section className={panel}><h2 className="mb-3 font-mono text-base font-semibold text-ink">3 · Upload and Submit</h2><label className="block text-sm" htmlFor="bulk-csv-file">Upload CSV file</label><div className="mt-2 flex min-w-0 items-center gap-3 rounded-md border border-dashed border-edge bg-base p-3 text-sm">
        <input ref={fileInput} id="bulk-csv-file" type="file" accept=".csv,text/csv" disabled={uploading||busy||submitted||(!canCreate&&!canDelete)} onChange={event=>{const file=event.target.files?.[0];if(file){event.target.value='';void upload(file)}}} className="sr-only"/>
        <button type="button" className={button+' shrink-0'} disabled={uploading||busy||submitted||(!canCreate&&!canDelete)} onClick={()=>fileInput.current?.click()}>Browse…</button>
        <span className="min-w-0 flex-1 break-all">{fileName||'No file selected.'}{fileName&&<span className="mt-1 block text-xs text-mute" role="status">{uploading?'Validating…':uploadId?'Uploaded':'Not uploaded'}</span>}</span>
        {fileName&&<button type="button" aria-label="Remove uploaded CSV" title="Remove uploaded CSV" disabled={busy||submitted} onClick={removeUpload} className="shrink-0 rounded px-2 py-1 text-lg text-dim hover:text-danger disabled:opacity-50">×</button>}
      </div><p className="mt-2 text-xs text-mute">{uploading?'Validating all rows…':'Choose the completed CSV template.'}</p><label className="mt-3 flex items-center gap-2 text-sm"><input type="checkbox" checked={canMail&&sendMail} disabled={!canMail||busy||submitted} onChange={event=>setSendMail(event.target.checked)} className="accent-action"/>Email configurations after creation</label><p className="mt-2 text-xs text-mute">Users without an email address are created and skipped for mail.</p><button type="button" className={primary+' mt-3'} disabled={!uploadId||uploading||busy||submitted} onClick={()=>setChooseAction(true)}>{busy?'Submitting…':submitted?'Batch submitted':'Submit'}</button>
      {chooseAction&&<div role="dialog" aria-labelledby="bulk-action-title" className="mt-4 rounded-md border border-accent/40 bg-accent/5 p-3"><h3 id="bulk-action-title" className="text-sm font-semibold text-ink">Choose Create or Delete</h3><p className="mt-1 text-xs">Total Users: {rows.length} · Maximum Limit: 5000</p><div className="mt-3 flex flex-wrap gap-2">{canCreate&&<button className={primary} type="button" onClick={()=>void run('create')}>Create users</button>}{canDelete&&<button className={button+' text-danger'} type="button" onClick={()=>void run('delete')}>Delete users</button>}<button className={button} type="button" onClick={()=>setChooseAction(false)}>Cancel</button></div></div>}
      </section></div>
    </div>
    {(completedAction || toast) && <p role="status" className="rounded-md border border-online/30 bg-online/10 p-3 text-sm text-online">
      {completedAction ? `Bulk ${completedAction === 'create' ? 'user creation' : 'user deletion'} completed successfully.` : toast}
    </p>}
    {errors.length>0&&<div role="alert" className="rounded-md border border-danger/30 bg-danger/10 p-3 text-sm text-danger">{errors.map((message,index)=><p key={index}>{message}</p>)}</div>}
    <section className={panel}><div className="mb-4 flex flex-wrap items-center justify-between gap-3"><h2 className="font-mono text-base font-semibold text-ink">4 · Uploaded File Data</h2><div className="flex flex-wrap gap-4 text-sm"><strong>Total Users: {rows.length}</strong><span>Maximum Limit: 5000</span>{uploadId&&<span className="text-online">CSV format valid</span>}</div></div>{rows.length?<CsvTable rows={rows.slice(page*25,(page+1)*25)}/>:<p className="py-6 text-sm text-mute">Upload a CSV file to display its exact data here.</p>}<div className="mt-3 flex flex-wrap items-center justify-between gap-3 text-xs text-mute"><span>{rows.length?`Showing ${page*25+1}–${Math.min((page+1)*25,rows.length)} of ${rows.length} rows`:'No file data'}</span><div className="flex gap-2"><button type="button" className={button} disabled={!page} onClick={()=>setPage(value=>value-1)}>Previous</button><button type="button" className={button} disabled={(page+1)*25>=rows.length} onClick={()=>setPage(value=>value+1)}>Next</button></div></div></section>
    <section className={panel}><h2 className="mb-3 font-mono text-base font-semibold text-ink">Bulk Activity History</h2><label className="mb-2 block text-sm" htmlFor="bulk-history-batch">Select a previous batch</label><select id="bulk-history-batch" className={input} value={selectedId} onChange={event=>setSelectedId(event.target.value)}><option value="">{historyItems.length?'Select a batch':'No bulk activity yet'}</option>{selectedId&&!historyItems.some(item=>item.id===selectedId)&&batch&&<option value={selectedId}>{batch.filename} · {batch.total} users</option>}{historyItems.map(item=><option key={item.id} value={item.id}>{new Date(item.created_at).toLocaleString('en-IN',{timeZone:'Asia/Kolkata'})} IST · {item.action??'Uploaded'} · {item.filename} · {item.total} users</option>)}</select><div className="mt-2 flex gap-2">{historyOffset>0&&<button type="button" className={button} onClick={()=>{setHistoryOffset(value=>Math.max(0,value-100));setSelectedId('')}}>Newer batches</button>}{historyItems.length===100&&<button type="button" className={button} onClick={()=>{setHistoryOffset(value=>value+100);setSelectedId('')}}>Older batches</button>}</div>
      {(history.isError||details.isError)&&<p role="alert" className="mt-3 text-sm text-danger">Unable to refresh batch history. Try refreshing the page.</p>}
      {batch&&<><div className="mt-4 flex flex-wrap gap-x-6 gap-y-2 text-sm"><span>Total Users: <strong>{batch.total}</strong></span><span>Created: <strong>{batch.created}</strong></span><span>Failed: <strong>{batch.failed}</strong></span><span>Deleted: <strong>{batch.deleted}</strong></span><span className={batch.status==='completed'?'text-online':'text-accent'}>Status: {batch.status.replaceAll('_',' ')}</span></div>{batch.action&&<p className="mt-2 text-xs text-mute">{Math.min(activityCount,batch.total)} of {batch.total} users processed{terminal.includes(batch.status)?'':' · Updates automatically'}.</p>}{batch.detail&&<p role="alert" className="mt-2 text-sm text-danger">{batch.detail}</p>}<div className="mt-4 flex flex-wrap gap-2"><button type="button" className={button} onClick={()=>void zip()} disabled={!canMail||!batch.configs||zipBusy}>{zipBusy?'Preparing ZIP…':`Download CONF ZIP (${batch.configs})`}</button><a className={button} href={`/api/v1/bulk-imports/batches/${batch.id}/csv`}>Download filled CSV</a><a className={button} href={`/api/v1/bulk-imports/batches/${batch.id}/results`}>Download results CSV</a></div><p className="mt-3 text-xs text-mute">To delete a previous batch, download its filled CSV, upload it above and choose Submit → Delete. Configuration archives are encrypted and available while the corresponding users and keys remain active.</p>
      <div className="mt-5 border-t border-edge pt-4"><div className="flex flex-wrap justify-between gap-2"><h3 className="font-semibold text-ink">Email delivery progress</h3><span className="text-xs text-mute">Configuration email</span></div><div className="mt-4 flex flex-wrap justify-between gap-2 text-sm"><strong>Accepted by Microsoft: {batch.mail_accepted} / {batch.mail_total}</strong><span className="text-accent">{batch.mail_paused?'Paused':mailWaiting?'Queued / sending':batch.send_mail?'Complete':'Mail not requested'}</span></div><div role="progressbar" aria-label="Emails accepted by Microsoft" aria-valuemin={0} aria-valuemax={100} aria-valuenow={mailPercent} className="mt-3 h-2 overflow-hidden rounded-full bg-raise"><div className="h-full bg-action" style={{width:`${mailPercent}%`}}/></div><p className="mt-3 text-xs text-dim">Total Users: {batch.total} · Waiting: {mailWaiting} · No Email: {batch.no_email} · Failed: {batch.mail_failed} · Needs Review: {batch.mail_review} · Cancelled: {batch.mail_cancelled}</p><p className="mt-2 text-xs text-mute">Shared sender queue: at most 5 emails per 30 seconds. Microsoft or tenant limits can pause delivery. Accepted does not confirm inbox delivery.</p><button type="button" className={button+' mt-3'} onClick={()=>void pause()} disabled={!canMail||!mailWaiting||pausing}>{batch.mail_paused?'Resume mail':'Pause mail'}</button></div>
      </>}
    </section>
  </div>
}

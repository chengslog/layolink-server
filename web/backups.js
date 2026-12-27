'use strict'
const scheduleErrors={
 schedule_busy:'正在备份或恢复，请完成后再操作。',
 schedule_stale:'备份计划已在其他页面更新。请返回加密备份，刷新后重试。',
 schedule_config:'无法读取或保存备份计划，请检查 go_private 卷和可用空间。',
 schedule_folder:'请在原 Compose 项目挂载独立的 /backups 目录并重新部署。',
 schedule_write:'备份写入失败，未记录具体原因。请查看下一次执行结果。',
 schedule_time:'请选择每日时间，保留份数须为 1 至 90 的整数。',
 schedule_snapshot:'生成快照失败。请检查数据卷、配置卷和备份目录的权限与可用空间。',
 schedule_verify:'新文件未通过解密或数据库校验。请检查卷空间和数据库完整性，已有备份已保留。',
 schedule_cleanup:'新备份已通过校验。部分旧文件未清理，请检查文件是否被替换或目录权限是否更改。'
}
const backupSteps={
 config:'保存备份计划或执行状态',folder:'检查备份目录',open:'打开备份目录',probe_create:'创建检查文件',probe_close:'关闭检查文件',probe_remove:'删除检查文件',
 create:'创建临时备份文件',snapshot:'生成数据库快照',write:'写入加密备份',sync:'将备份文件同步到磁盘',seek:'定位到备份文件开头',
 verify:'解密并校验快照',stat:'读取备份文件属性',close:'关闭备份文件',check:'核对临时备份文件',target:'检查目标文件名',
 rename:'重命名备份文件',sync_dir:'将备份目录变更同步到磁盘',cleanup:'核验或清理旧备份'
}
function backupMessage(code,failure){
 if(!failure||!Object.hasOwn(backupSteps,failure.step))return message[code]||message.unavailable
 const volume=['snapshot','verify','config'].includes(failure.step)
 const reasons={
  denied:volume?'访问被拒绝。请让 NAS 管理员核对原数据卷、配置卷和备份目录的访问权限。':'访问被拒绝。请在 NAS 文件管理中核对容器用户对备份目录的权限，包括创建、重命名和删除。无法确认用户时请联系 NAS 支持。',
  readonly:volume?'文件系统只读。请在 NAS 中检查原存储空间及卷的读写状态。':'文件系统只读。请在 Docker 中核对 /backups 挂载，并在 NAS 中检查所在存储空间是否只读。',
  space:'存储空间或可用文件数不足。请在 NAS 存储管理中检查可用容量，保留原备份并扩容或清理无关文件。',
  quota:'已超出配额。即使磁盘还有空间，也请在 NAS 中检查用户和共享文件夹的使用限额。',
  unsupported:'文件系统不支持此操作。请联系 NAS 支持确认当前存储是否支持这一步骤。',
  unknown:'未能确定具体原因。请在 NAS 中检查存储状态，并将失败步骤提供给 NAS 支持。'
 }
 const hint=Object.hasOwn(reasons,failure.reason)?reasons[failure.reason]:reasons.unknown
 return (code==='schedule_cleanup'?'新备份已通过校验。':'')+backupSteps[failure.step]+'失败。'+hint
}
const backupStamp=t=>t?new Date(t).toLocaleString('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}):'暂无记录'
const mountLine='      - ./backups:/backups'
function mountGuide(){
 return `<div class="mount-guide"><p>在绿联项目目录创建 <code>backups</code> 文件夹，允许容器用户 UID 1000 读写。在原服务的 <code>volumes</code> 下，紧接两个原卷追加这一行。</p>
 <div class="mount-snippet"><code>${esc(mountLine.trim())}</code>${button('复制','backup-copy','copy','subtle btn-sm')}</div>
 <p>保留项目名和两个原卷，重新部署后回到这里设置。请在容器详情里核对实际挂载路径。</p></div>`
}
function scheduleCard(){
 const s=state.schedule, working=s.running||s.queued
 const bad=s.issue&&!working
 const label=working?'备份中':bad?'待处理':s.enabled?'已启用':s.mounted?'未启用':'未挂载'
 const status=badge(label,working?'blue':bad?'warn':s.enabled?'good':'')
 let body=''
 if(bad&&(s.issue!=='schedule_folder'||s.failure))body+=info(s.issue==='schedule_cleanup'?'备份清理提醒':'定时备份异常',esc(backupMessage(s.issue,s.failure)),'warn')
 if(!s.mounted&&!s.failure)body+=mountGuide()
 else if(!s.enabled&&!bad)body+='<p>每天将同步数据加密保存到 NAS 的备份目录。首次启用后立即备份并校验。</p>'
 if(s.enabled||s.last){
  const rows=[]
  if(s.enabled)rows.push(['每日执行',esc(s.at)+'（北京时间）'],['保留份数',s.keep+' 份'],[working?'当前进度':'下次执行',working?(s.queued?'等待执行':'正在生成并校验'):backupStamp(s.next)])
  if(s.last)rows.push(['上次成功',backupStamp(s.last)+' · '+databaseSize(s.bytes)])
  if(s.enabled&&!s.last)rows.push(['上次成功','暂无记录'])
  body+=dl(rows)
  if(s.file)body+=`<div class="backup-file">${icon('webdav',17)}<code>${esc(s.file)}</code></div>`
 }
 const controls=[]
 if(s.mounted&&!working&&(!bad||s.enabled)){
  if(s.enabled){
   controls.push(button('修改计划','schedule','','ghost btn-md'),button('立即备份','backup-run','','primary btn-md'))
   controls.push(moreMenu('backup-schedule',[{label:'停用定时备份',action:'backup-stop',ico:'alert',danger:true}],'btn-md','更多定时备份操作'))
  }else{
   controls.push(button('设置定时备份','schedule','clock','primary btn-md'))
  }
 }else if(s.enabled&&!working){
  controls.push(button('停用定时备份','backup-stop','','danger btn-md'))
 }
 if(controls.length)body+='<div class="actions">'+controls.join('')+'</div>'
 return card('定时备份',body,status,'schedule-card')
}
function backup(){
 const s=state.schedule
 return stack(scheduleCard()+block(line('backup','下载加密备份','保存在当前设备','backup-download')+
  (state.previous?line('backup','下载恢复前的副本','使用上次恢复时的备份口令解密。','previous'):'')+
  line('upload','从备份恢复','选择 .db.age 文件','restore'))+
  help('备份中有哪些内容？','<p>包含同步数据库里的同步数据、设备摘要和写回状态。管理密码、证书、解析凭据与转发规则保留在配置卷中。恢复后需要重新配对设备。</p>'+button('查看数据存储位置','about','next','subtle after btn-sm'))+
  (s.mounted?help('在绿联上哪里查看备份？','<p>在容器详情中查看 /backups 对应的 NAS 文件夹。按推荐配置，文件在原项目目录的 backups 文件夹里。</p><p>计划按北京时间执行。错过多次只补一份，失败后最迟一小时重试。定时和立即备份共用保留份数，只有新文件通过解密校验后才会清理本服务生成的旧文件。</p>'):''))
}
function schedule(){
 const s=state.schedule
 const inputs=s.enabled?'':newPass('独立备份口令','pass')+field('再次输入口令','repeat','password','required maxlength="256" autocomplete="new-password"')
 return stack(card(s.enabled?'修改备份计划':'设置定时备份',`<form data-form="schedule">
  <input type="hidden" name="operation" value="save"><input type="hidden" name="revision" value="${s.revision}">
  ${field('每日执行时间（北京时间）','at','time',`required value="${esc(s.at)}"`)}
  ${field('保留份数（1 至 90）','keep','number',`required inputmode="numeric" min="1" max="90" step="1" value="${s.keep}"`)}
  ${inputs}
  <p>${s.enabled?'继续使用已有口令。下次备份成功后按新份数清理。如需更换口令，请先停用再重新设置。':'口令须与管理密码不同，将加密保存在配置卷中。请另外保存一份，恢复时需要原口令。'}</p>
  ${primary(s.enabled?'保存计划':'启用并立即备份','btn-lg')}</form>`)+
  help('保存位置和保留规则','<p>文件写到 /backups 对应的 NAS 文件夹。可保留 1 至 90 份。立即备份也计入份数，旧文件在新备份校验成功后才会清理。</p>'))
}
async function backupAction(type){
 const s=state.schedule
 if(type==='backup-download'){
  confirmAction('backup','下载加密备份','此次下载单独设置口令，与管理密码不同。请将口令和文件分开保存。','下载加密备份',
    newPass('独立备份口令','pass')+field('再次输入口令','repeat','password','required autocomplete="new-password"'))
 }else if(type==='backup-copy'){
  try{await navigator.clipboard.writeText(mountLine);notify('挂载行已复制')}
  catch{notify('请手动复制挂载行，并与原卷对齐。',true)}
 }else if(type==='backup-stop'){
  confirmAction('schedule','停用定时备份','将移除保存的备份口令，已有文件会保留。恢复旧备份仍需原口令。','确认停用',
   `<input type="hidden" name="operation" value="disable"><input type="hidden" name="revision" value="${s.revision}">`)
 }else if(type==='backup-run'){
  const ticket=csrf
  await api('schedule',{operation:'run',revision:s.revision})
  if(ticket!==csrf)return
  await refresh(true,true)
  notify('已安排立即备份')
 }
}

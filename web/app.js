'use strict'
const app=document.querySelector('#app'), modal=document.querySelector('#modal'), toast=document.querySelector('#toast')
let csrf='', version='', release='', state=null, page='overview', toastTimer, secretTimer, busy=false
let statusStale=false, lastCheck=0
const titles={
 overview:'概览',devices:'同步管理',services:'外网访问',system:'系统设置',
 pair:'添加设备',device:'设备详情',handoff:'写回状态',cert:'域名与证书',config:'配置域名与凭据',certDetail:'证书详情',
 ports:'防火墙',legacy:'旧入口详情',route:'服务详情',template:'添加服务',editService:'填写服务',confirmService:'确认转发',
 apps:'应用管理',diagnostics:'诊断与日志',backup:'加密备份',schedule:'备份计划',restore:'从备份恢复',security:'管理安全',remote:'远程管理',change:'修改管理密码',about:'服务信息'
}
const tabs={overview:'概览',devices:'同步',services:'外网访问',system:'系统'}
const groups={devices:['devices','device','pair','handoff'],services:['services','cert','certDetail','config','legacy','ports','route','template','editService','confirmService'],system:['system','apps','diagnostics','backup','schedule','restore','security','remote','change','about']}
const groupOf=k=>Object.entries(groups).find(([,set])=>set.includes(k))?.[0]||'overview'
const paths={
 apps:'M12 3 3 7.5 12 12l9-4.5zM3 7.5v9L12 21l9-4.5v-9M12 12v9',
 services:'M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0M3 12h18M12 3q-8 9 0 18 8-9 0-18',
 system:'M4 6h8m4 0h4M4 12h2m4 0h10M4 18h10m4 0h2M12 6a2 2 0 1 0 4 0 2 2 0 1 0-4 0M6 12a2 2 0 1 0 4 0 2 2 0 1 0-4 0M14 18a2 2 0 1 0 4 0 2 2 0 1 0-4 0',
 next:'m9 5 7 7-7 7',back:'m15 5-7 7 7 7',
 about:'M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0M12 11v5m0-9v.4',
 more:'M5 12h.01M12 12h.01M19 12h.01',
 web:'M3 6q0-2 2-2h14q2 0 2 2v12q0 2-2 2H5q-2 0-2-2zM3 9h18M6 6.5h.1M9 6.5h.1',
 edit:'m5 15 11-11 4 4-11 11-5 1zM14 6l4 4',
 pulse:'M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0m5 0 3 3 5-6',
 handoff:'M4 7h16M16 3l4 4-4 4M20 17H4m4 4-4-4 4-4',
 webdav:'M3 6a2 2 0 0 1 2-2h5l2 3h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2zM8 13h8m-3-3 3 3-3 3',
 ports:'M3 7h13m-5-4 5 4-5 4M21 17H8m5 4-5-4 5-4M3 14v6m18-16v6',
 router:'M4 13h16a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-4a2 2 0 0 1 2-2zM6 13V6M18 13V6M6 17h.2M10 17h.2M14 17h4M9 5a5 5 0 0 1 6 0M11 8a2 2 0 0 1 2 0',
 trash:'M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14M10 11v6m4-6v6',
 overview:'M3 3h8v9H3zM14 3h7v5h-7zM14 11h7v10h-7zM3 15h8v6H3z',
 cert:'M12 2 3 6v6q1 7 9 10 8-3 9-10V6zM8 12l3 3 5-6',
 devices:'M15 14H4a1 1 0 0 1-1-1V5q0-1 1-1h15q1 0 1 1v3M8 18h5m-3-4v4M16 10h6v11h-6zM19 18v.2',
 diagnostics:'M2 12h5l3-9 4 18 3-9h5',
 backup:'M5 17a5 5 0 0 1 1-10 7 7 0 0 1 13 2 4.5 4.5 0 0 1 .5 8M12 11v10m-4-4 4 4 4-4',
 security:'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3m-4 4v3',
 logout:'M10 4H4v16h6M9 12h12m-5-5 5 5-5 5',
 refresh:'M20 9a8.5 8.5 0 0 0-15-3L3 9m0-6v6h6M4 15a8.5 8.5 0 0 0 15 3l2-3m0 6v-6h-6',
 plus:'M5 12h14M12 5v14',arrow:'M5 12h14m-6-6 6 6-6 6',
 copy:'M8 8h12v13H8zM4 16H3V3h12v1',close:'M5 5l14 14M19 5 5 19',
 check:'m4 12 5 5 11-11',clock:'M21 12A9 9 0 1 1 3 12a9 9 0 1 1 18 0M12 7v5l3 2',
 data:'M4 6a8 3 0 1 0 16 0 8 3 0 1 0-16 0M4 6v12a8 3 0 0 0 16 0V6M4 12a8 3 0 0 0 16 0',
 phone:'M6 2h12v20H6zM11 18h2',
 desktop:'M2 4h20v13H2zM8 21h8M12 17v4',alert:'M12 3 2 21h20zM12 9v4m0 4v.2',upload:'M12 16V3M7 8l5-5 5 5M4 15v5h16v-5',
 moon:'M20 14.5A8.5 8.5 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z',
 sun:'M12 7a5 5 0 1 0 0 10 5 5 0 1 0 0-10zM12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41'
}
const desktopRoots=new Set(['overview','devices','handoff','services','cert','ports','apps','diagnostics','backup','security','about'])
const icon=(name,size=19)=>`<svg width="${size}" height="${size}" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="${name==='more'?'2.6':'1.8'}" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[name]}"/></svg>`
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))
const fmt=(t,seconds=false)=>t?new Date(t).toLocaleString('zh-CN',{hour12:false,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:seconds?'2-digit':undefined}):'暂无记录'
const date=t=>t?new Date(t).toLocaleDateString('zh-CN',{year:'numeric',month:'2-digit',day:'2-digit'}):'尚未签发'
const brand=`<div class="brand"><img src="/logo-horizontal.svg?v=2" alt="叠应同步"></div>`
const roles={writer:'桌面写回',editor:'手机编辑',reader:'只读'}
const message={
 apps_folder:'请在原项目创建 Apps 并追加 ./Apps:/apps 挂载，允许 UID 1000 读写后重新部署。',
 apps_denied:'读取应用目录被拒绝。请核对 Apps 挂载及容器用户的访问权限，保留原文件。',
 apps_write:'写入未完成，原有文件请保留。请核对应用目录权限和可用空间。',
 apps_invalid:'请核对源清单与原配置卷，勿覆盖已有文件。',
 apps_cert:'请先配置有效的同步域名与 HTTPS 证书并发布应用。',
 github_identity:'自动模式需要仓库、工作流和可信用户的数字 ID。',github_changed:'候选已变化，请刷新结果后重新核对。',github_storage:'请检查私有目录和密钥。',apps_conflict:'同一构建号内容不同，已暂停发布，请使用新构建号。',apps_duplicate:'此版本已存在，无需重复上传。',
 apps_busy:'已有版本正在上传，请稍后重试。',apps_build:'请提高整数构建号，并确认版本号没有回退。',apps_bundle:'请选择原始标识为 com.chengslog.chaoxi 的叠应包。',invalid_ipa:'请核对 IPA 结构、arm64 主程序、版本、构建号及更新说明。',
 ...remoteErrors,...portErrors,...davErrors,...serviceErrors,...scheduleErrors,confirm:"请先核对并确认操作。",
 credentials:'验证未通过，请检查密码或一次性代码。',claim_unavailable:'认领码已过期或已被使用。请检查是否已认领，首次安装可在绿联重启容器获取新码。',
 password:'请使用至少 12 个字符的管理密码。',login_required:'会话已失效，请重新登录。',slow_down:'尝试次数过多，请在 5 分钟后再试。',csrf:'会话已更换，请刷新页面后重试。',
 origin:'请从局域网管理地址重新打开页面。',lan_only:'此入口仅允许使用配置的局域网 IP 访问。',dns_config:'请检查域名、解析区、凭据、等待时间和服务协议。密钥必须成对填写。',
 invalid:'请检查输入内容和当前状态。',duplicate:'此设备名称已使用，撤销后的名称也不能重复。',device_name:'设备名称无效，请使用 1 至 64 个字符。',
 issuing:'证书任务正在运行，请稍后查看。',backup_pass:'备份口令至少 12 个字符，且须与管理密码不同。',backup_invalid:'口令错误、备份损坏或数据库格式不兼容。原数据库未替换。',
 pending_restore:'当前有写回或预约，请完成核对再恢复。',backup_size:'该数据库超过 4 GiB，无法通过网页恢复。',too_large:'文件过大。',unavailable:'操作未完成，请在诊断与日志中检查卷权限及可用空间。'
}
function appWriteMessage(failure){
 const steps={stage:'创建上传临时目录',create:'创建安装包',write:'写入安装包',sync:'同步安装包到磁盘',close:'关闭安装包',notes:'保存更新说明',keys:'保存私有源密钥',publish:'发布版本目录',index:'保存版本清单'}
 if(!failure||!Object.hasOwn(steps,failure.step))return message.apps_write
 const folder=failure.step==='keys'?'私有配置目录':'Apps 目录'
 const reasons={denied:'访问被拒绝。请核对'+folder+'对容器用户的创建、改名和删除权限。',readonly:folder+'为只读。请核对挂载和存储状态。',space:'可用空间或文件数不足。请核对存储容量。',quota:'配额不足。请核对用户和共享文件夹的限额。',unsupported:'当前文件系统不支持此操作。'}
 return steps[failure.step]+'失败。'+(Object.hasOwn(reasons,failure.reason)?reasons[failure.reason]:'原因尚未确定，请保留原文件并检查存储状态。')
}
function notify(text,bad=false){
 toast.textContent=text;toast.className=bad?'bad':'';toast.hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>toast.hidden=true,bad?5100:2300)
}
async function api(cmd,data={},download=false){
 const headers={'X-LayoLink':'1','X-CSRF':csrf}, options=cmd==='session'?{}:{method:'POST',headers}
 if(cmd==='status'&&typeof AbortSignal.timeout==='function')options.signal=AbortSignal.timeout(12000)
 if(cmd!=='session'){
  if(data instanceof FormData)options.body=data
  else{headers['Content-Type']='application/json';options.body=JSON.stringify(data)}
 }
 const r=await fetch('/api/'+cmd,options)
 if(download&&r.ok){
  const url=URL.createObjectURL(await r.blob()),a=document.createElement('a')
  a.href=url;a.download=r.headers.get('content-disposition')?.split('filename=')[1]||'layolink.db.age';a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);return {}
 }
 const result=await r.json()
 if(!r.ok){
  if(['login_required','csrf'].includes(result.error)){signOut()}
  if(cmd==='app-upload'&&result.error==='apps_write')throw Error(appWriteMessage(result.failure))
  if(cmd==='services'&&data.operation==='inspect'&&result.error==='route_port'&&result.reason==='risk'&&result.risk?.ticket)return {risk:result.risk}
  if(cmd==='services'&&(['route_port','route_exposed'].includes(result.error)||result.error==='route_offline'&&result.reason==='http_response')){
   const spec=data.operation==='apply'?current.preview?.spec:data
   const text=result.error==='route_exposed'?message.route_exposed:servicePortMessage(result.reason,spec?.port,spec?.kind)
   throw Object.assign(Error(text),{field:'port'})
  }
  const text=cmd==='schedule'&&result.failure?backupMessage(result.error,result.failure):message[result.error]||'操作未完成，请检查输入和服务状态。'
  const fields={route_domain:'subdomain',route_duplicate:'subdomain',route_target:'ip',route_name:'name',route_conflict:'subdomain',remote_reserved:'subdomain',remote_device:'name',remote_compare:'code',remote_pair:'code',remote_login:'password',credentials:data.code?'code':'password',password:data.next?'next':'password',device_name:'id',duplicate:'id',backup_pass:'pass',port_invalid:'port'}
  throw Object.assign(Error(text),{field:fields[result.error],code:result.error})
 }
 return result
}
const field=(label,name,type='text',attrs='',help='')=>`<label>${label}<input name="${name}" type="${type}" ${attrs}>${help?`<small>${help}</small>`:''}</label>`
const password=()=>field('管理密码','password','password','required maxlength="256" autocomplete="current-password"')
const newPass=(label,name)=>field(label,name,'password','required minlength="12" maxlength="256" autocomplete="new-password" placeholder="至少 12 个字符"')
const repeatPass=()=>field('再次输入密码','repeat','password','required autocomplete="new-password"')
const errorBox='<p class="error" role="alert" hidden></p>'
// All action buttons carry explicit bordered visual weight and 3-tier sizing (btn-lg/btn-md/btn-sm).
const button=(label,action,ico='',cls='',checking=false)=>{
 const risk=/^(?:service-off:|port-forget:|app-rotate$|app-disable$)/.test(action)
 const glyph=ico||({'feed-edit':'edit','feed-delete':'trash','feed-check':'refresh','app-rotate':'refresh'}[action.split(':')[0]]||'')
 const hasSize=/\bbtn-(?:lg|md|sm)\b/.test(cls)
 const sizeCls=hasSize?'':' btn-md'
 return `<button type="button" class="control ${cls}${sizeCls}${risk?' danger':''}" data-do="${action}"${checking?' disabled aria-busy="true"':''}>${glyph?icon(glyph,15):''}<span class="control-label">${label}</span></button>`
}
const badge=(text,kind='')=>`<span class="badge ${kind}">${esc(text)}</span>`
const tag=(text,kind='')=>`<span class="badge tag ${kind}">${esc(text)}</span>`
const primary=(label,size='btn-lg')=>`${errorBox}<button type="submit" class="primary control ${size}">${label}</button>`
const info=(title,text,type='')=>`<div class="notice ${type}">${icon(type==='warn'?'alert':'cert',20)}<div><strong>${title}</strong><p>${text}</p></div></div>`
const releaseText=()=>'叠应同步 '+release
const releaseLabel=()=>`<small class="release-label">${esc(releaseText())}</small>`

/* --------------------------------------------------------------------------
   Overflow "···" Popover Menu (ARIA menu + keyboard + viewport anti-clipping)
   -------------------------------------------------------------------------- */
function moreMenu(key,items,size='btn-sm',label='更多操作'){
 const safe=String(key).replace(/[^a-zA-Z0-9_-]/g,'_')
 const menuId='menu-'+safe
 const rows=items.map(item=>{
  if(item.sep)return '<div class="menu-sep" role="separator"></div>'
  return `<button type="button" class="menu-item${item.danger?' danger':''}" role="menuitem" data-do="${esc(item.action)}">${item.ico?icon(item.ico,15):''}<span>${esc(item.label)}</span></button>`
 }).join('')
 return `<div class="more-menu"><button type="button" class="control subtle icon ${size} more-trigger" data-menu-toggle="${esc(key)}" aria-haspopup="menu" aria-expanded="false" aria-controls="${menuId}" aria-label="${esc(label)}">${icon('more',15)}<span class="control-label"><span class="sr">${esc(label)}</span></span></button><div class="menu-popover" id="${menuId}" role="menu" aria-label="${esc(label)}" hidden>${rows}</div></div>`
}
let activeMenuTrigger=null, menuScrollY=0
function closeMenus(restoreFocus=false){
 const prev=activeMenuTrigger
 document.querySelectorAll('.more-trigger[aria-expanded="true"]').forEach(btn=>{
  btn.setAttribute('aria-expanded','false')
  const pop=document.getElementById(btn.getAttribute('aria-controls'))
  if(pop)pop.hidden=true
 })
 activeMenuTrigger=null
 if(restoreFocus&&prev?.isConnected)prev.focus({preventScroll:true})
}
function positionMenu(trigger,pop){
 pop.style.left='0px'
 pop.style.top='0px'
 const tr=trigger.getBoundingClientRect()
 const mw=pop.offsetWidth||160, mh=pop.offsetHeight||88
 const pad=8
 let left=tr.right-mw
 if(left<pad)left=pad
 if(left+mw>window.innerWidth-pad)left=Math.max(pad,window.innerWidth-mw-pad)
 let top=tr.bottom+6
 if(top+mh>window.innerHeight-pad&&tr.top-mh-6>=pad){
  top=tr.top-mh-6
 }else if(top+mh>window.innerHeight-pad){
  top=Math.max(pad,window.innerHeight-mh-pad)
 }
 pop.style.left=Math.round(left)+'px'
 pop.style.top=Math.round(top)+'px'
}
function openMenu(trigger,focusFirst=false){
 const already=trigger.getAttribute('aria-expanded')==='true'
 closeMenus(false)
 if(already)return
 const pop=document.getElementById(trigger.getAttribute('aria-controls'))
 if(!pop)return
 trigger.setAttribute('aria-expanded','true')
 pop.hidden=false
 positionMenu(trigger,pop)
 activeMenuTrigger=trigger
 menuScrollY=window.scrollY
 if(focusFirst)pop.querySelector('[role^="menuitem"]')?.focus({preventScroll:true})
}
window.addEventListener('scroll',()=>{
 if(!activeMenuTrigger)return
 if(Math.abs(window.scrollY-menuScrollY)>16){closeMenus(false);return}
 const pop=document.getElementById(activeMenuTrigger.getAttribute('aria-controls'))
 if(pop&&!pop.hidden)positionMenu(activeMenuTrigger,pop)
},true)
// A service's Remove action moves into the menu on phones. Keep keyboard focus
// on its visible launcher when the viewport changes, including during a dialog.
function visibleLauncher(button){
 if(!button?.isConnected)return
 if(button.getClientRects().length)return button
 const actions=button.closest('.service-actions')
 if(actions)return [...actions.querySelectorAll(':scope > .danger, .more-trigger')].find(el=>el.getClientRects().length)
}
window.addEventListener('resize',()=>{
 const focused=activeMenuTrigger||document.activeElement
 if(activeMenuTrigger)closeMenus(false)
 if(focused?.closest('.service-actions'))visibleLauncher(focused)?.focus({preventScroll:true})
})
document.addEventListener('keydown',e=>{
 if(!activeMenuTrigger){
  const trig=e.target.closest?.('.more-trigger')
  if(trig&&(e.key==='ArrowDown'||e.key==='Enter'||e.key===' ')){
   e.preventDefault();openMenu(trig,true)
  }
  return
 }
 const pop=document.getElementById(activeMenuTrigger.getAttribute('aria-controls'))
 if(!pop||pop.hidden){activeMenuTrigger=null;return}
 const items=[...pop.querySelectorAll('[role^="menuitem"]:not(:disabled)')]
 if(e.key==='Escape'){e.preventDefault();closeMenus(true);return}
 if(e.key==='Tab'){closeMenus(false);return}
 if(!items.length)return
 const idx=items.indexOf(document.activeElement)
 if(e.key==='ArrowDown'){e.preventDefault();items[(idx+1+items.length)%items.length].focus({preventScroll:true})}
 else if(e.key==='ArrowUp'){e.preventDefault();items[(idx-1+items.length)%items.length].focus({preventScroll:true})}
 else if(e.key==='Home'){e.preventDefault();items[0].focus({preventScroll:true})}
 else if(e.key==='End'){e.preventDefault();items[items.length-1].focus({preventScroll:true})}
})

function auth(mode){
 closeMenus(false)
 clearPickers(app)
 if(isRemote)return remoteAuth(mode)
 const claim=mode==='claim',reset=mode==='reset'
 document.title='叠应同步 · 局域网管理'
 app.innerHTML=`<section class="auth"><div class="authbox"><div class="joinBrand"><img src="/logo-vertical.svg?v=2" alt="叠应同步"></div>
 <form data-form="${mode}" class="authform"><h2>${claim?'认领管理后台':reset?'重置管理密码':'欢迎回来'}</h2>
 <p>${claim?'请在绿联 Docker 容器日志中查找一次性认领码，并核对管理证书指纹。有效期为 15 分钟。':reset?'输入上次保存的恢复码。重置后原会话全部退出，将生成新的恢复码。':'使用此 NAS 上创建的管理密码登录。'}</p>
 ${claim||reset?field(claim?'一次性认领码':'恢复码','code','password','required autocomplete="one-time-code"')+newPass(claim?'设置管理密码':'新管理密码','password')+repeatPass():password()}
 ${primary(claim?'认领并登录':reset?'重置并登录':'登录','btn-lg')}
 ${claim?'':button(reset?'返回登录':'忘记密码',reset?'login':'reset','','subtle btn-md')}</form><small class="private">${icon('security',15)} 仅限局域网管理</small>${releaseLabel()}</div></section>`
 mountHeader()
}
let modalTrigger=null
function modalTabbables(){
 return [...modal.querySelectorAll('button:not(:disabled):not([aria-disabled="true"]), [href], input:not(:disabled):not([type="hidden"]):not([aria-disabled="true"]), select:not(:disabled):not([aria-disabled="true"]), textarea:not(:disabled):not([aria-disabled="true"]), [tabindex]:not([tabindex="-1"])')]
  .filter(el=>el.getClientRects().length>0&&getComputedStyle(el).visibility!=='hidden')
}
function closeModal(restoreFocus=false){
 clearTimeout(secretTimer)
 const review=modal.querySelector('form[data-form="serviceRisk"]')?.review
 if(review&&csrf)cancelServiceReview(review)
 const prev=modalTrigger
 modalTrigger=null
 clearPickers(modal)
 if(modal.open)modal.close()
 modal.className=''
 modal.replaceChildren()
 if(restoreFocus)visibleLauncher(prev)?.focus({preventScroll:true})
}
modal.addEventListener('cancel',e=>{e.preventDefault();if(!busy)closeModal(true)})
modal.addEventListener('keydown',e=>{
 if(e.key!=='Tab'||!modal.open)return
 const list=modalTabbables()
 if(!list.length)return
 const first=list[0], last=list[list.length-1], heading=modal.querySelector('.dialog-head h2'), cur=document.activeElement
 if(e.shiftKey){
  if(cur===heading||cur===modal||cur===first||!modal.contains(cur)){
   e.preventDefault()
   last.focus({preventScroll:true})
  }
 }else if(cur===last||!modal.contains(cur)){
  e.preventDefault()
  first.focus({preventScroll:true})
 }
})

// Unified Centered Card Dialog (3 widths: S 440px / M 520px / L 600px, zero right drawers)
function dialog(title,content,opts='center'){
 closeMenus(false)
 const opener=document.activeElement&&!modal.contains(document.activeElement)?document.activeElement:modalTrigger
 closeModal(false)
 modalTrigger=opener
 const cfg=typeof opts==='string'?{mode:opts,size:''}:(opts||{})
 const mode=cfg.mode||'center'
 const size=['s','m','l'].includes(cfg.size)?cfg.size:(mode==='verify'?'m':'s')
 const cls=['modal-'+size]
 if(mode==='danger')cls.push('modal-danger')
 else if(mode==='verify')cls.push('modal-verify')
 modal.className=cls.join(' ')
 const headBadge=(mode==='danger'||mode==='verify')?`<span class="dialog-risk-dot" aria-hidden="true">${icon(mode==='danger'?'alert':'cert',16)}</span>`:''
 const head=`<div class="dialog-head top"><div class="dialog-risk-head">${headBadge}<h2 tabindex="-1">${title}</h2></div>${button('<span class="sr">关闭</span>','cancel','close','subtle icon btn-sm')}</div>`
 modal.innerHTML=head+`<div class="dialog-body">${content}</div>`+(cfg.footer?`<div class="dialog-foot dialog-actions">${cfg.footer}</div>`:'')
 const body=modal.querySelector('.dialog-body')
 const form=body?.querySelector(':scope > form')
 if(form){
  const submit=form.querySelector('[type=submit]')
  const op=form.elements.namedItem('operation')?.value
  const destructive=['delete','remove','disable','rotate','close','forget'].includes(op)||
   ['revoke','abandon','freeze'].includes(form.dataset.form)||(form.dataset.form==='apps'&&op==='publisher'&&state.apps.publishing)
  if(submit){
   submit.classList.remove('btn-lg','btn-sm')
   submit.classList.add('btn-md')
   if(destructive){
     const serviceDetail=page==='route'&&form.dataset.form==='serviceAction'
     if(serviceDetail)modal.classList.add('service-confirm')
     if(serviceDetail&&op==='disable'){
      submit.classList.remove('primary')
      submit.classList.add('danger')
     }else submit.classList.add('destructive')
    if(!modal.classList.contains('modal-danger'))modal.classList.add('modal-danger')
   }
  }
  const extra=[...body.children].filter(el=>el!==form)
  const innerBody=document.createElement('div')
  innerBody.className='dialog-body'
  while(form.firstChild){
   if(form.firstChild===submit)break
   innerBody.append(form.firstChild)
  }
  for(const el of extra)innerBody.append(el)
  const foot=document.createElement('div')
  foot.className='dialog-foot dialog-actions'
  foot.innerHTML=button('取消','dismiss','','ghost btn-md')
  if(submit)foot.append(submit)
  form.classList.add('dialog-form')
  form.replaceChildren(innerBody,foot)
  body.replaceWith(form)
 }
 modal.setAttribute('aria-label',title)
 modal.showModal()
 enhancePickers(modal)
 modal.querySelector('.dialog-body')?.scrollTo(0,0)
 modal.querySelector('h2')?.focus({preventScroll:true})
}
function reveal(value,recovery=false){
 dialog(recovery?'保存管理员恢复码':'复制设备令牌',
 `<p>${recovery?'请将恢复码保存到密码管理器。忘记管理密码时可用它重置，使用一次后失效。':'请通过安全通道交给对应设备，勿替换已有的 CX1 配对密钥。令牌无法再次查看。'}</p>
 <div class="secret"><code id="once">${esc(value)}</code>${button('复制','copy-secret','copy','subtle btn-sm')}</div>
 <small>2 分钟后自动关闭，请勿截图或转发。</small>`,
 {mode:'center',size:'s',footer:button('已保存','cancel','','primary btn-md')})
 secretTimer=setTimeout(closeModal,120000)
}
function confirmAction(cmd,title,desc,label,inputs='',opts='center'){
 const cfg=typeof opts==='string'?{mode:opts,size:'s'}:opts
 const risk=(cfg.mode||'center')==='center'&&(['revoke','abandon','freeze'].includes(cmd)||/value="(?:delete|remove|disable|rotate|close|forget)"/.test(inputs))?'danger':(cfg.mode||'center')
 dialog(title,`<form data-form="${cmd}"><p>${desc}</p>${inputs}${primary(label,'btn-md')}</form>`,{mode:risk,size:cfg.size||'s'})
}
const active=()=>state.devices.filter(d=>!d.revoked)
const endpoint=()=>`https://${state.certificate.serving||state.certificate.domain}:${state.port}`
const dl=rows=>`<dl>${rows.map(([k,v])=>`<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>`
const card=(t,body,action='',cls='')=>`<section class="card ${cls}"><div class="top"><h2>${t}</h2>${action}</div>${body}</section>`
const empty=(t,desc,ico,action='')=>`<div class="empty"><span class="empty-ico" aria-hidden="true">${icon(ico,22)}</span><strong>${t}</strong><p>${desc}</p>${action}</div>`
// Browser history stores only opaque entry IDs. Drafts are in-memory and
// scoped to a single session. Never capture passwords, file inputs or tokens.
const frame=(key,arg='')=>({key,arg,id:++entryID,y:0})
let entryID=0, trail=[], current=frame('overview'), tabScroll={}, filter='all', logDomain='', refreshID=0
if('scrollRestoration' in window.history)window.history.scrollRestoration='manual'
function remember(){
 current.y=window.scrollY
 if(tabs[page])tabScroll[page]=current.y
 const fields=app.querySelectorAll('form[data-draft] [name]')
 current.draft={}
 for(const el of fields){
  if(!['name','subdomain','ip','port','scheme','websocket','manualDNS','id','role','domain','zone','wait'].includes(el.name)||['password','file','hidden'].includes(el.type))continue
  current.draft[el.name]=el.type==='checkbox'?el.checked:el.value
 }
}
function appear(){
 page=current.key
 paint()
 for(const el of app.querySelectorAll('form[data-draft] [name]')){
  if(!Object.hasOwn(current.draft||{},el.name))continue
  if(el.type==='checkbox')el.checked=current.draft[el.name]
  else el.value=current.draft[el.name]
 }
 enhancePickers(app)
 if(page==='editService')updateServiceForm()
 window.scrollTo(0,current.y)
 const h=document.querySelector('#title')
 h?.focus({preventScroll:true})
}
function go(key,arg='',root=false,fields={}){
 if(!Object.hasOwn(titles,key))return
 closeMenus(false)
 remember()
 if(root||Object.hasOwn(tabs,key)){
  trail=[]
  current=frame(key,arg)
  current.y=tabScroll[key]||0
  window.history.replaceState({entry:current.id},'')
 }else{
  trail.push(current)
  current=Object.assign(frame(key,arg),fields)
  if(key==='editService')current.rev=state.services.revision
  window.history.pushState({entry:current.id},'')
 }
 appear()
}
function back(){
 if(trail.length)window.history.back()
 else go(groupOf(page),'',true)
}
window.addEventListener('popstate',e=>{
 if(modal.open){closeModal();window.history.pushState({entry:current.id},'');return}
 if(!csrf||!state||isRemote)return
 const i=trail.findIndex(v=>v.id===e.state?.entry)
 if(i<0){window.history.replaceState({entry:current.id},'');return}
 remember()
 current=trail[i]
 trail.length=i
 appear()
})
function signOut(){
 csrf='';state=null;refreshID++
 clearRemoteSecrets()
 statusStale=false;lastCheck=0
 current=frame('overview');trail=[];tabScroll={};filter='all';logDomain='';page='overview'
 closeMenus(false)
 closeModal();auth('login')
}
const iconBtn=(label,action,name,cls='')=>button(' <span class="sr">'+esc(label)+'</span>',action,name,'icon '+cls)
const tile=(ic,tone='')=>`<span class="tile ${tone}">${icon(ic,20)}</span>`
const more=()=>`<span class="chevron">${icon('next',16)}</span>`
const line=(ic,title,sub,action,extra='',tone='')=>`<button type="button" data-do="${action}" class="line">${tile(ic,tone)}<span class="grow"><b>${esc(title)}</b>${sub?' <small>'+esc(sub)+'</small>':''}</span>${extra}${more()}</button>`
const help=(name,content)=>`<details class="help"><summary>${esc(name)}</summary><div>${content}</div></details>`
const block=html=>`<section class="card flat">${html}</section>`
const stack=html=>`<div class="stack">${html}</div>`
const shortTime=t=>t?new Date(t).toLocaleString('zh-CN',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hour12:false}):'暂无记录'
const serviceList=()=>state.services.rules
const certified=c=>c.ready&&c.domain===c.serving

// Keep one theme popover for the entire document, including sign-in.
const headerBar=document.createElement('header')
let appearance
function mountHeader(){
 const main=app.querySelector('.main'),host=main||app.querySelector('.authbox')
 appearance?.close()
 if(!headerBar.childElementCount){
  headerBar.className='ds-topbar-wrap ds-appearance'
  headerBar.innerHTML=`<div class="topbar-surface"><div class="headerInner ds-theme-row">
  <div id="crumb"></div><h1 id="title" tabindex="-1"></h1><div class="head-tools">
  ${iconBtn('刷新状态','refresh','refresh','subtle btn-md')}
  <button type="button" class="control subtle btn-md ds-theme-trigger" aria-expanded="false" aria-controls="appearance-options"><span class="ds-swatch-dot" aria-hidden="true"></span><span class="control-label">主题</span><svg viewBox="0 0 24 24" stroke="currentColor" stroke-width="2" fill="none" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg></button>
  </div></div><div id="appearance-options" class="ds-theme-options ds-theme-popover" role="group" aria-label="主题设置" hidden></div></div>`
  headerBar.addEventListener('layods:themechange',({detail})=>{
   if(detail.persistence==='unavailable'&&detail.source==='selection')notify('无法保存外观偏好，仅本页生效。',true)
  })
 }
 host.prepend(headerBar)
 if(window.LayoDSTheme)appearance??=LayoDSTheme.mount(headerBar)
 else headerBar.querySelector('.ds-theme-trigger').hidden=true
}

const pickers=new Map()
function clearPickers(host){
 for(const [field,picker] of pickers){
  if(host.contains(field)||!field.isConnected){picker.destroy();pickers.delete(field)}
 }
}
function enhancePickers(host){
 if(!window.LayoDSControls)return
 for(const field of host.querySelectorAll('select:not([multiple])')){
  if(pickers.has(field)){pickers.get(field).refresh();continue}
  if(!field.hidden&&field.id&&field.labels.length)pickers.set(field,LayoDSControls.select(field,{searchable:field.options.length>10}))
 }
}
function fieldControl(el){
 return pickers.has(el)?document.getElementById(el.id+'-control'):el
}
function shell(){
 const n=(key,label,ic=key)=>`<button type="button" data-do="${key}" data-nav="${key}" class="navitem">${icon(ic,19)}<span>${label}</span></button>`
 const t=(key,label)=>`<button type="button" data-do="${key}" data-nav="${key}" class="navitem"><span class="tab-ico">${icon(key,20)}</span><span>${label}</span></button>`
 app.innerHTML=`<div class="layout"><aside>${brand}<nav aria-label="主导航">
 ${n('overview','概览')}
 <h2>同步管理</h2>${n('devices','设备管理')}${n('handoff','写回状态')}
 <h2>外网访问</h2>${n('services','服务转发')}${n('cert','域名与证书')}${n('ports','防火墙','router')}
 <h2>系统设置</h2>${n('apps','应用管理')}${n('diagnostics','诊断与日志')}${n('backup','加密备份')}${n('security','管理安全')}${n('about','服务信息')}
 </nav><div class="foot">${icon('security',17)}<div class="grow"><span>局域网管理</span>${releaseLabel()}</div>${iconBtn('退出登录','logout','logout','subtle btn-sm')}</div></aside>
 <div class="main"><div class="content"><div id="stale-banner" hidden></div><div id="view"></div></div></div>
 <nav class="tabbar" aria-label="底部导航">${Object.entries(tabs).map(([k,v])=>t(k,v)).join('')}</nav></div>`
 mountHeader()
}
function renderStaleBanner(){
 const slot=document.querySelector('#stale-banner')
 if(!slot)return
 if(!statusStale){slot.hidden=true;slot.replaceChildren();return}
 slot.hidden=false
 slot.innerHTML=`<div class="retry-banner" role="status"><div class="retry-banner-main">${icon('alert',18)}<div><strong>与管理服务连接已中断</strong><span>${lastCheck?'上次更新 '+shortTime(lastCheck)+' · 当前展示为本地快照':'状态暂不可用，请检查局域网连接后重试'}</span></div></div>${button('立即重试','refresh','refresh','ghost btn-md')}</div>`
}
function paint(){
 closeMenus(false)
 clearPickers(app)
 if(isRemote)return paintRemote()
 if(!app.querySelector('.layout'))shell()
 const group=groupOf(page), root=Object.hasOwn(tabs,page)
 const currentNav=({pair:'devices',device:'devices',config:'cert',certDetail:'cert',editService:'services',template:'services',confirmService:'services',route:'services',legacy:'services',change:'security',remote:'security',restore:'backup',schedule:'backup'})[page]||page
 document.querySelectorAll('nav [data-nav]').forEach(el=>{
  const selected=el.dataset.nav===(el.closest('aside')?currentNav:group)
  if(selected)el.setAttribute('aria-current','page');else el.removeAttribute('aria-current')
 })
 const title=page==='editService'&&current.editing?'编辑服务':titles[page]
 document.title=title+' · 叠应同步'
 const layout=app.querySelector('.layout')
 layout.classList.toggle('subpage',!root)
 layout.dataset.desktopRoot=desktopRoots.has(page)?'true':'false'
 const trailLabel=trail.at(-1)?.key||group
 document.querySelector('#crumb').innerHTML=root?(page==='overview'?brand.replace('class="brand"','class="small-brand"'):''):button(`<span><span class="sr">返回</span>${titles[trailLabel]}</span>`,'back','back','subtle back btn-md')
 document.querySelector('#title').textContent=title
 renderStaleBanner()
 document.querySelector('#view').innerHTML=renderers[page]()
 enhancePickers(app)
 if(page==='editService')updateServiceForm()
}
const caption=(title,note)=>title+(note?' <small class="port-caption">'+esc(note)+'</small>':'')

const presenceLabels={online:'在线',offline:'离线',unseen:'未连接',revoked:'已撤销',unknown:'状态未知'}
function presence(d){
 if(d.revoked)return 'revoked'
 if(statusStale||!['online','offline','unseen'].includes(d.presence))return 'unknown'
 return d.presence
}
function deviceBadge(d){
 const key=presence(d)
 return `<span class="presence badge ${key==='online'?'good':''}" data-presence="${key}">${presenceLabels[key]}</span>`
}
function onlineSummary(rows,total=false){
 if(!rows.length)return ''
 const n=rows.filter(d=>presence(d)==='online').length
 const count=total?rows.length+' 台 · ':''
 return count+(statusStale?'状态未知':n+' 台在线')
}
function presenceHelp(){
 return help('如何判断设备在线？',`<p>最近 ${esc(state.presenceWindowSeconds)} 秒内成功访问过同步接口的设备显示为「在线」，超时后显示为「离线」。本次启动后还没有访问记录的设备显示为「未连接」。页面通常每 8 秒刷新一次。</p><p>手机锁屏、应用进入后台或暂停同步都可能让设备暂时离线。这里显示的是同步连接状态，不能判断设备是否开机。</p>`)
}
function deviceLine(d){
 const id=state.devices.indexOf(d)
 const last=d.last?shortTime(d.last):'暂无记录'
 return `<button type="button" class="line device-row" data-do="device:${id}">
 ${tile(d.role==='editor'?'phone':'desktop','neutral')}
 <span class="device-info"><b>${esc(d.id)}</b><span class="device-meta">
 <span>${esc(roles[d.role])}</span><span class="seen"><span class="sr">上次访问</span>${last}</span></span></span>
 ${deviceBadge(d)}${more()}</button>`
}
function issues(){
 const list=[], c=state.certificate, w=state.webdav
 const add=(ic,name,sub,action,tone='warn')=>list.push({ic,name,sub,action,tone})
 if(c.configured&&!c.busy&&(!certified(c)||c.failed||/失败/.test(c.stage)))add('cert',c.stage,c.hint||'请核对域名和签发进度。','cert-main',c.failed||/失败/.test(c.stage)?'warn':'')
 if(state.pending)add('handoff',state.pending.frozen?'写回已冻结':'等待写回确认',state.pending.device+' · 第 '+state.pending.rev+' 版','handoff',state.pending.frozen?'warn':'')
 if(state.schedule.issue&&!state.schedule.running)add('backup','定时备份待处理',backupMessage(state.schedule.issue,state.schedule.failure),'backup')
 if(state.services.broken)add('services','无法加载转发配置','请核对原项目地址和私有卷。','services')
 serviceList().forEach((r,i)=>{
  if(r.cleanup||r.spec.enabled&&(r.problem||r.certificate.failed||(!r.ready&&!r.certificate.busy)))add('services',r.spec.name,r.problem?message[r.problem]:r.cleanup?'仍有证书验证记录需要清理。':r.certificate.hint||r.certificate.stage,'route:'+i,r.problem||r.certificate.failed||r.cleanup?'warn':'')
 })
 if(w.issue!=='unmapped'&&(w.issue||w.enabled&&(!w.ready||w.problem)))add('webdav','旧 WebDAV 入口需检查',message[w.problem]||'请核对旧端口和内网证书。','legacy')
 const p=state.ports
 if(p.broken||p.book.pending||p.book.rules?.some(r=>r.state==='partial'))add('router','防火墙待核对','请重新读取 AX9000 配置。','ports')
 return list
}
function issueRows(items){
 return items.map(x=>line(x.ic,x.name,x.sub,x.action,'',x.tone)).join('')
}
function overview(){
 return overviewContent()+`<footer class="server-version">服务端版本 ${esc(release)}</footer>`
}
function overviewContent(){
 const c=state.certificate, devices=active(), first=!certified(c)&&!devices.length&&!state.last, needDevice=certified(c)&&!devices.length
 if(first||needDevice){
  const wait=first&&c.configured
  const next=first?(wait?'查看签发进度':'配置域名与证书'):'添加设备'
  const heading=needDevice?'连接第一台设备':wait?(c.failed?'检查证书签发':'正在准备同步入口'):'设置同步地址'
  const sub=needDevice?endpoint():wait?(c.hint||c.stage):'填写绿联 DDNS 域名，后台会自动申请和续签证书。'
  return `<section class="welcome card"><div class="setup-progress"><span class="stepcount">首次设置 · ${first?1:2} / 2</span>
  <div class="steps"><i></i><i class="${needDevice?'on':''}"></i></div></div>
  ${tile(needDevice?'devices':'cert')}<div class="grow"><h2>${heading}</h2><p>${esc(sub)}</p></div>
  ${button(next,needDevice?'add':wait?'cert-main':'config','arrow','primary btn-lg')}</section>`
 }
 const problems=issues(), warning=!certified(c)||!!state.pending?.frozen
 const status=!certified(c)?c.busy?'证书签发中':'同步入口待配置':state.pending?.frozen?'写回已冻结':state.pending?'等待写回确认':state.last?'同步服务已就绪':'等待设备连接'
 const recent=devices.slice().sort((a,b)=>(Date.parse(b.last)||0)-(Date.parse(a.last)||0)).slice(0,4)
 const numbers=[['同步版本',state.rev,'handoff'],['已配对设备',devices.length,'devices'],['已启用转发',serviceList().filter(r=>r.spec.enabled).length+Number(!!state.webdav.enabled),'services']]
 return `<section class="summary card"><div class="summary-head">${tile(warning?'alert':'diagnostics',warning?'warn':'good')}
 <div class="grow"><h2>${status}</h2><p>${state.last?'最近访问 '+fmt(state.last):'本次启动后暂无同步请求'}</p></div>
 ${certified(c)?button('复制同步地址','copy-url','copy','ghost btn-md'):button('查看证书','cert-main','cert','ghost btn-md')}</div>
 <div class="numbers">${numbers.map(([key,value,target])=>`<button data-do="${target}" type="button"><span>${key}${more()}</span><strong>${esc(value)}</strong></button>`).join('')}</div></section>
 ${problems.length?card('当前事项',issueRows(problems.slice(0,3)),problems.length>3?button('全部 '+problems.length,'diagnostics','','subtle btn-sm'):''):''}
 <div class="grid">${card(caption('最近设备',onlineSummary(devices)),recent.length?recent.map(deviceLine).join(''):empty('暂无设备','请到同步管理添加设备。','devices'),button('管理','devices','next','subtle after btn-sm'))}
 ${card('近期日志',eventList(state.events.slice(0,4),true),button('全部日志','diagnostics','next','subtle after btn-sm'))}</div>`
}
function devices(){
 const rows=active(),disabled=state.devices.filter(d=>d.revoked)
 const actions='<div class="device-actions">'+(certified(state.certificate)?button('复制同步地址','copy-url','copy','ghost btn-md'):'')+button('添加设备','add','plus','primary btn-md')+'</div>'
 const columns='<div class="device-columns" aria-hidden="true"><span>设备名称</span><span>同步权限</span><span>上次访问</span><span>连接状态</span></div>'
 return card(caption('已配对设备',onlineSummary(rows,true)),rows.length?columns+rows.map(deviceLine).join(''):empty('暂无设备','添加设备后，通过专属令牌连接。','devices'),actions,'paired')+
 block(line('handoff','写回状态',null,'handoff',badge(state.pending?'待确认':state.held?'已预约':'可用',state.pending?'warn':'good')))+
 (disabled.length?help('已撤销的设备（'+disabled.length+'）',disabled.map(deviceLine).join('')):'')+
 (rows.length?presenceHelp():'')
}
function device(){
 const d=state.devices.find(item=>item.id===current.device)
 if(!d)return missing('devices')
 const ix=state.devices.indexOf(d)
 return stack(card(esc(d.id),dl([['同步权限',esc(roles[d.role])],['上次访问',d.last?fmt(d.last,true):'本次启动后暂无记录'],['设备游标',esc(d.n)]]),deviceBadge(d))+
 (!d.revoked?block(line('edit','更改权限','','role:'+ix)+line('trash','撤销设备','','revoke:'+ix,'','danger'))+presenceHelp():''))
}
function pair(){
 const intro=state.rev?'在新设备的同步设置中填写服务地址和本次生成的令牌。已有设备继续使用原令牌。':'为第一台设备生成专属令牌。其他设备连接时，请沿用同一套配对密钥。'
 return stack(card('设备信息',`<form data-form="register" data-draft>
 ${field('设备名称','id','text','required maxlength="64" placeholder="例如，家中的电脑" autocomplete="off"')}
 <div class="picker-field"><label for="device-role">设备权限</label><select id="device-role" name="role"><option value="writer">Windows 桌面 · 可写回</option><option value="editor">iPhone · 可编辑</option><option value="reader">只读 · 仅查看</option></select></div>
 <p>${intro}</p>${primary('生成设备令牌','btn-lg')}</form>`))
}
function handoff(){
 const p=state.pending,held=state.held
 const status=badge(p?(p.frozen?'已冻结':'待确认'):held?'已预约':'可用',p?(p.frozen?'bad':'warn'):held?'blue':'good')
 return stack(card('写回进度',dl([['当前状态',p?(p.frozen?'已冻结':'等待写回确认'):held?'已预约':'可用'],['负责设备',esc(p?.device||held?.device||'无')],['目标版本',`<span class="mono">${esc(p?.rev||held?.rev||'无')}</span>`],['当前版本',`<span class="mono">${esc(state.rev)}</span>`],['已确认版本',`<span class="mono">${esc(state.confirmed)}</span>`],['待核对原生变更',`<span class="mono">${esc(state.origins)}</span>`],['预约到期',held?fmt(held.expires):'无']])+
 (p?`<p>${p.frozen?'请先在桌面核对回读结果。只在确认从未写入时解除。':'请由原设备核对写回结果。设备丢失时可冻结写回。'}</p><div class="row">${button(p.frozen?'核实并解除':'冻结写回',p.frozen?'abandon':'freeze','','danger btn-md')}</div>`:''),status)+
 block(line('diagnostics','查看同步日志','','filter-sync')))
}
const categories={all:'全部',sync:'同步',service:'转发',cert:'证书',ports:'防火墙',system:'系统'}
function category(e){
 if(e.domain||/^证书|TXT|ACME|DNS|验证|^本地预检|^签发|^生成私钥/.test(e.stage))return 'cert'
 if(/服务转发|WebDAV/.test(e.stage))return 'service'
 if(/端口|防火墙/.test(e.stage))return 'ports'
 if(/同步|设备|写回/.test(e.stage))return 'sync'
 return 'system'
}
function eventList(events,compact=false){
 return events.length?`<ol class="events ${compact?'brief':''}">${events.map(e=>`<li class="${/失败|冲突|异常|存储/.test(e.stage)?'warning':''}">
 <div class="top"><b>${esc(compact&&e.stage==='同步冲突'?'发生过同步冲突':e.stage)}</b><time>${shortTime(e.at)}</time></div>
 ${e.domain?'<small>'+esc(e.domain)+'</small>':''}${compact?'':`<p>${esc(e.msg)}</p>`}</li>`).join('')}</ol>`:empty('暂无记录','本次运行还没有符合条件的事件。','clock')
}
function diagnostics(){
 const currentIssues=issues()
 const events=state.events.filter(e=>(filter==='all'||category(e)===filter)&&(!logDomain||e.domain===logDomain))
 const picker=`<div class="filters"><div class="picker-field"><label class="sr" for="log-filter">日志分类</label><select id="log-filter">${Object.entries(categories).map(([k,v])=>`<option value="${k}" ${k===filter?'selected':''}>${v}</option>`).join('')}</select></div>${filter==='cert'?domainPicker():''}</div>`
 return (currentIssues.length?card('当前事项',issueRows(currentIssues)):block(`<div class="line static">${tile('pulse','good')}<span><b>暂无待处理问题</b><small>以下日志包含本次启动以来的历史记录。</small></span></div>`))+
 card('事件日志',picker+eventList(events),'<small>最近 80 条</small>')
}
const checkingFeeds=new Set()
const appDate=value=>{
 const d=new Date(value)
 if(!value||isNaN(d)||d.getFullYear()<2000)return '暂无记录'
 const two=n=>String(n).padStart(2,'0')
 return `${d.getFullYear()}/${two(d.getMonth()+1)}/${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`
}
const iosVersion=v=>v?.version&&v.buildVersion?esc(v.version)+' ('+esc(v.buildVersion)+')':'暂无记录'
const appOrigin=v=>v.origin?.split(' · ')[0]||'手动上传或原发布接口'
function privateRelease(a){
 const v=a.versions?.[0],ready=v&&a.packageReady&&state.certificate.ready
 const status=statusStale?badge('状态待刷新','warn'):!v?badge('未发布'):ready?badge('已发布','good'):badge(a.packageReady?'证书未就绪':'安装包不可用','warn')
 const data=v?`${ready?`<div class="ios-number">${esc(v.version)} <span>构建 ${esc(v.buildVersion)}</span></div>`:`<h3>当前源版本不可用</h3><p>最新发布记录　${iosVersion(v)}</p>`}
  <div class="ios-meta"><span>来源 <b>${esc(appOrigin(v))}</b></span><span>发布于 <b>${appDate(v.date)}</b></span></div>`:'<h3>尚未发布 iOS 版本</h3><p>添加 GitHub 来源或手动上传 IPA，发布后即可在手机上添加私有源。</p>'
 const links=(ready?button('查看源链接与二维码','app-link','copy','primary btn-md'):'')+(v?button('撤销旧链接','app-rotate','','danger btn-md'):'')
 return `<section class="card ios-release"><div class="ios-main"><div class="row"><h2>叠应 · iOS 私有源</h2>${status}</div>${data}
 ${v&&!ready?'<p>'+(a.packageReady?'请先检查同步域名和 HTTPS 证书。':'这是源目录中的最新记录，请检查安装包文件及权限。')+'</p>':''}</div>
 ${links?'<div class="ios-links">'+links+'</div>':''}</section>`
}
function feedSummary(s,versions){
 const history=versions.filter(v=>v.origin?.split(' · ')[0].toLowerCase()===s.Repo.toLowerCase())
 const latest=s.Latest||{},c=s.Candidate||{},result=s.Result||''
 const run=latest.Run||(!s.Auto&&c.Run)
 const published=run&&history.find(v=>v.origin.split(' · ')[1]==='#'+run)
 const checking=s.Checking||checkingFeeds.has(s.ID)
 const pending=!s.Auto&&c.Key&&!s.Approved&&s.Enabled
 let build='暂无记录',hint='',label='未检查',tone='',reason=''
 if(published){
  build=iosVersion(published)
  hint='已发布 · #'+run
 }else if(s.Auto&&run){
  build=latest.Build?(latest.Version?esc(latest.Version)+' ('+esc(latest.Build)+')':'构建 '+esc(latest.Build)):'版本未核验'
  hint=(latest.Stage==='matched'?'产物标注':'分支标注')+' · #'+run
 }else if(c.Key||latest.Name){
  const name=latest.Name||c.Name
  const named=/^LayoLink-([0-9]+\.[0-9]+\.[0-9]+)-([1-9][0-9]*)-unsigned$/.exec(name)
  build=named?named[1]+' ('+named[2]+')':'运行 #'+esc(run)
  hint=named?'产物标注 · #'+run:name
 }else if(s.Checked)build='暂无可确认构建'
 const review=pending&&result==='等待管理员确认此构建'
 if(checking){label='检查中';tone='blue'}
 else if(result.includes('内容不同')){label='冲突暂停';tone='bad';reason=result}
 else if(review){label='待批准';tone='warn'}
 else if(result==='已确认，等待拉取'){label='已批准，待拉取';tone='blue'}
 else if(result.startsWith('没有匹配'))label='无匹配构建'
 else if(result&&result!=='未发现新的获准发布构建'&&!result.startsWith('已发布 ')&&!result.startsWith('已自动发布 ')&&!result.includes('跳过重复')){
  label='检查异常';tone='bad';reason=result
 }else if(latest.Stage==='unsigned'){label='未获授权';tone='warn'}
 else if(latest.Stage==='listed'){label='已发现';tone='blue'}
 else if(result.includes('跳过重复'))label='已跳过重复包'
 else if(published||/^已(自动)?发布 /.test(result)&&history.length){label='已发布';tone='good'}
 else if(s.Checked)label='无新发布'
 const id=esc(s.ID)
 const overflow=moreMenu('feed-'+id,[
  {label:'编辑',action:'feed-edit:'+id,ico:'edit'},
  {sep:true},
  {label:'删除',action:'feed-delete:'+id,ico:'trash',danger:true}
 ],'btn-sm','更多操作：'+s.Repo)
 return `<article class="repo-row" data-feed-id="${id}">
  <div class="repo-head"><h3>${esc(s.Repo)}</h3><div class="repo-mode">${badge(s.Enabled?'启用':'停用',s.Enabled?'good':'')}${tag(s.Auto?'自动发布':'逐包确认',s.Auto?'blue':'')}</div></div>
  <div class="repo-tools">
   ${review&&!checking?button('核对并批准','feed-approve:'+id,'','primary btn-sm'):''}
   ${s.Enabled?button(checking?'检查中':'立即检查','feed-check:'+id,'','ghost btn-sm',checking):''}
   ${overflow}
  </div>
  <div class="repo-data">
   <div><small>本源最近发布</small><strong>${iosVersion(history[0])}</strong>${history.length?'<small>'+appDate(history[0].date)+'</small>':''}</div>
   <div><small>最近发现</small><strong>${build}</strong>${hint?'<small>'+esc(hint)+'</small>':''}</div>
   <div><small>上次检查</small>${badge(label,tone)}<small>${appDate(s.Checked)}</small></div>
  </div>
  ${reason?'<p class="repo-error">'+esc(reason)+'</p>':''}
 </article>`
}
function githubSources(a){
 const feeds=a.feeds
 if(feeds.broken)return info('无法读取 GitHub 来源','请检查私有目录和密钥，自动检查已暂停。','warn')
 const list=feeds.sources.map(s=>feedSummary(s,a.versions||[])).join('')
 return card('GitHub Actions',list||empty('暂无 GitHub 来源','添加仓库后，可在这里查看检查结果、逐包核对或自动发布记录。','apps'),
 '<div class="repo-tools">'+iconBtn('打包与发布帮助','feed-help','about','subtle btn-md')+button('添加来源','feed-add','plus','ghost btn-md')+'</div>','repo-list')
}
async function feedOperation(type,id){
 if(type==='feed-help')return dialog('打包与发布帮助',`<div class="app-guide">
 <p>启用后每 5 分钟检查一次。检查完成后本页自动刷新。最近发现仅表示已识别到运行，分支或产物名中的版本信息尚未经过 IPA 校验。</p>
 <p>逐包模式需要核对并批准。自动模式只接受可信用户首次手动触发且成功的 ios-check.yml 及对应的专用 GitHub 发布状态，普通测试不会发布。</p>
 <p>私仓分支格式为 daily-构建号-提交短码-随机码，产物为 LayoLink-版本号-构建号-unsigned。公开仓使用 daily-版本号-构建号 和 package 模式，产物为 LayoLink-unsigned。ZIP 根目录只放同名 IPA。</p>
 </div>`,{mode:'center',size:'l',footer:button('知道了','cancel','','primary btn-md')})
 const s=state.apps.feeds.sources.find(item=>item.ID===id)||{}
 if(type!=='feed-add'&&!s.ID)return
 if(type==='feed-check'){
  if(s.Checking||checkingFeeds.has(id)||!s.Enabled)return
  const started=Date.now()
  checkingFeeds.add(id)
  updateAppStatus()
  const session=csrf
  try{
   await api('github',{operation:'check',id})
   if(csrf===session&&page==='apps')await refresh(false,true)
  }finally{
   await new Promise(resolve=>setTimeout(resolve,Math.max(0,800-(Date.now()-started))))
   checkingFeeds.delete(id)
   if(csrf===session&&page==='apps')updateAppStatus()
  }
  return
 }
 const form=(s,op,body,label)=>`<form data-form="github"><input type="hidden" name="id" value="${esc(s.ID)}"><input type="hidden" name="operation" value="${op}">${body}${primary(label,'btn-md')}</form>`
 const edit=s=>{
  const input=(label,name,key,help='',required=true)=>field(label,name,'text',`value="${esc(s[key])}" ${required?'required':''}`,help)
  const details=s.ID?`<details><summary>检查详情</summary><p>上次成功处理 ${appDate(s.Success)}</p><p>${esc(s.Result||'暂无记录')}</p></details>`:''
  return form(s,'save',input('仓库','repo','Repo','owner/repo')+input('可信工作流 ID','workflow','Workflow','数字编号')+
   `<label class="check"><input type="checkbox" name="auto" ${s.Auto?'checked':''}>按 GitHub 发布信号自动发布</label>
   <fieldset data-mode="manual" ${s.Auto?'hidden disabled':''}><legend>逐包确认（默认）</legend>
    ${input('分支','branch','Branch','精确名称，可使用临时打包分支')}${input('产物名','artifact','Artifact','精确名称或以 * 结尾的前缀')}${input('指定运行编号（可选）','run','RunFilter','留空检查最新成功的手动运行',false)}
   </fieldset>
   <fieldset data-mode="auto" ${s.Auto?'':'hidden disabled'}><legend>自动发布授权</legend>
    ${input('仓库数字 ID','repoID','RepoID')}${input('可信用户数字 ID','actorID','ActorID','必须由此用户触发工作流并创建发布状态。')}
    <p>仅检查启用后首次手动触发且成功的 ios-check.yml 日常打包，匹配版本化或固定名称的单个未签名产物。无需填写临时分支和构建号。</p>
    <details><summary>发布信号约定</summary><p>打包完成后，在完整提交上写入 success 提交状态。上下文使用下列格式，说明填写 ZIP 的 sha256:摘要，可追加「 | 用户说明」。缺少信号不会发布。</p><code class="app-hash">layolink/publish-ipa/v1/&lt;run&gt;/1/&lt;产物 ID&gt;/&lt;完整 SHA&gt;</code></details>
   </fieldset>`+
   field('单仓库精细令牌','credential','password','autocomplete="new-password" '+(s.ID?'':'required'),(s.ID?'留空沿用，切换仓库须重新填写。保存会清除待发布确认。':'')+'仅授权本仓库 Actions 读取和默认元数据读取，自动模式另需 Commit statuses 读取。')+
   `<label class="check"><input type="checkbox" name="enabled" ${s.Enabled?'checked':''}>启用检查</label>`+details,'保存来源')
 }
 if(type==='feed-add'||type==='feed-edit'){
  return dialog(s.ID?'编辑来源':'添加来源',edit(s),{mode:'center',size:'m'})
 }
 if(type==='feed-delete')return dialog('删除来源',form(s,'delete','<p>确认删除 <code class="mono">'+esc(s.Repo)+'</code>？已发布版本将保留。</p>','确认删除来源'),{mode:'danger',size:'s'})
 if(type==='feed-approve'){
  const c=s.Candidate
  if(!c.Key||s.Approved||s.Checking)return
  return dialog('核对并批准',form(s,'approve',`<div class="verify-box"><p class="mono">${esc(s.Repo)} · 运行 #${esc(c.Run)} · ${esc(c.Name)}</p>
    <code class="app-hash">提交 ${esc(c.SHA)}</code><code class="app-hash">${esc(c.Digest)}</code></div>
    <input type="hidden" name="key" value="${esc(c.Key)}">`+
    field('用户更新说明（可选）','releaseNotes','text','maxlength="1000"','留空仅显示版本和构建号。')+
    field('预期构建号','build','text','required inputmode="numeric" pattern="[1-9][0-9]*"','请输入上方产物对应的整数构建号以防误批。')+
    '<label class="check confirm-check"><input type="checkbox" name="confirmed" required><span>我已核对打包用途、提交、摘要及说明，批准发布到私有源</span></label>','确认并拉取'),{mode:'verify',size:'m'})
 }
}
function appHistory(a){
 const versions=a.versions||[]
 const history=versions.map(v=>`<details data-build="${esc(v.buildVersion)}"><summary><span class="history-label"><span>${iosVersion(v)} · ${databaseSize(v.size)}</span><time>${appDate(v.date)}</time></span></summary><p class="app-hash">${esc(v.origin||'手动上传或原发布接口')}</p><p class="app-notes">${esc(v.localizedDescription)||'暂无更新说明'}</p><small>SHA-256</small><code class="app-hash">${esc(v.sha256)}</code></details>`).join('')
 return card('版本历史',history||empty('尚未发布版本','上传 IPA 或通过 GitHub Actions 发布后，版本与校验摘要将记录在此。','clock'))
}
// Keep password fields, file inputs and open dialogs out of the refreshed DOM.
function updateAppStatus(){
 const target=document.getElementById('apps-live')
 if(!target||!state?.apps)return
 const a=state.apps
 const markup=privateRelease(a)+githubSources(a)
 if(target._markup!==markup){
  closeMenus(false)
  const focus=target.contains(document.activeElement)&&document.activeElement.dataset.do
  target.innerHTML=markup
  target._markup=markup
  if(focus)[...target.querySelectorAll('[data-do]')].find(b=>b.dataset.do===focus)?.focus({preventScroll:true})
 }
 const history=document.getElementById('apps-history')
 const html=appHistory(a)
 if(history._markup!==html){
  const expanded=[...history.querySelectorAll('details[open]')].map(d=>d.dataset.build)
  history.innerHTML=html
  history._markup=html
  for(const d of history.querySelectorAll('details'))d.open=expanded.includes(d.dataset.build)
 }
}
function appManagement(){
 const a=state.apps
 const location='<p>文件保存在 compose.yaml 同级的 <code>./Apps/</code>，与备份目录并列。每个版本包含 LayoLink.ipa 和 notes.txt，根目录保存 source.json。</p>'
 if(a.issue)return card('叠应 · LayoLink',location+info('应用管理不可用',message[a.issue],'warn'))
 const guide=`<div class="app-guide">
 <p>仅支持上传叠应 iPhone 安装包（IPA），系统将自动校验应用标识，请核对来源。</p>
 <p><strong>安装与更新</strong>　在 AltStore Classic 或 SideStore 中添加私有源，即可安装和更新叠应。签名和续签由手机端工具完成。</p>
 <p><strong>安全提示</strong>　持链接者可下载全部版本，请妥善保管链接。无需向 NAS 提供 Apple 凭据。</p>
 <details><summary>技术详情</summary><p>原始应用标识（Bundle ID）<code>${esc(a.bundle||'com.chengslog.chaoxi')}</code></p></details>
 </div>`
 return stack('<div id="apps-live" class="stack" aria-live="polite">'+privateRelease(a)+githubSources(a)+'</div>'+
 card('上传版本',`<form data-form="app-upload">${field('IPA 文件','ipa','file','required accept=".ipa"','单架构 arm64，最大 256 MiB。构建号须递增。')}<label>更新说明<textarea class="app-upload-notes" name="notes" rows="1" maxlength="4000"></textarea></label>${primary('发布到私有源','btn-lg')}</form>`)+
 '<div id="apps-history">'+appHistory(a)+'</div>'+
 card('安装与存储',guide+location)+
 card('构建服务上传','<p>仅供构建服务上传 IPA。此令牌独立于同步配对和只读链接。</p><div class="actions">'+(a.publishing?button('停用发布令牌','app-disable','','danger btn-md'):'')+button(a.publishing?'更换发布令牌':'创建发布令牌','app-publisher','','primary btn-md')+'</div>'))
}
function appSecret(value,qr){
 let image=''
 if(qr){
  const path=qr.map((row,y)=>row.map((ink,x)=>ink?'M'+x+' '+y+'h1v1h-1z':'').join('')).join('')
  image=`<svg class="app-qr" viewBox="0 0 ${qr.length} ${qr.length}" role="img" aria-label="私有源二维码" shape-rendering="crispEdges"><path fill="black" d="${path}"/></svg>`
 }
 dialog(qr?'私有源链接':'保存发布令牌',
 image+`<div class="secret"><code id="once">${esc(value)}</code>${button('复制','copy-secret','copy','subtle btn-sm')}</div><small>${qr?'扫描获取地址，复制到侧载工具的添加源页面。':'仅显示一次，请存入构建服务的密钥管理器。'} 2 分钟后关闭。</small>`,
 {mode:'center',size:'s',footer:button('完成','cancel','','primary btn-md')})
 secretTimer=setTimeout(closeModal,120000)
}
async function appOperation(op){
 if(op==='link'){
  const session=csrf
  const result=await api('apps',{operation:op})
  if(session===csrf&&page==='apps')appSecret(result.link,result.qr)
  return
 }
 const prompt={rotate:['撤销旧链接','旧源、二维码和下载地址将失效。请重新添加新源。'],publisher:['生成发布令牌','旧发布令牌立即失效。新令牌可发布更新，请私密保存。'],disable:['停用发布令牌','停止自动发布，保留已发布版本和只读链接。']}[op]
 confirmAction('apps',prompt[0],prompt[1],prompt[0],`<input type="hidden" name="operation" value="${op}">`)
}

function system(){
 return stack(block(line('apps','应用管理','叠应 · 私有更新源','apps')+line('diagnostics','诊断与日志','','diagnostics',issues().length?badge('待处理 '+issues().length,'warn'):'')+line('backup','加密备份','','backup'))+
 block(line('security','管理安全','','security')+line('about','服务信息',releaseText(),'about'))+button('退出登录','logout','','full ghost btn-md'))
}
function databaseSize(bytes){
 if(!Number.isFinite(bytes)||bytes<=0)return ''
 const units=['B','KiB','MiB','GiB','TiB']
 let unit=0
 while(bytes>=1024&&unit<units.length-1){bytes/=1024;unit++}
 return bytes.toLocaleString('zh-CN',{maximumFractionDigits:1})+' '+units[unit]
}
function storageCard(){
 const s=state.storage
 if(!s)return ''
 const location=(ico,label,path,volume,extra='')=>`<div class="storage-row">
 ${tile(ico,'neutral')}<div class="grow"><b>${label}</b><code>${esc(path)}</code>
 <small>默认卷 ${volume}${extra?' · '+esc(extra):''}</small></div></div>`
 return card('数据存储',`<div class="storage-paths">
 ${location('data','同步数据库',s.database,'go_data',databaseSize(s.databaseBytes))}
 ${location('security','管理配置与证书',s.privateDir,'go_private')}
 </div><p>以上为容器内路径。默认使用 Docker 命名卷，Compose 项目文件夹可以为空。</p>`,
 button('加密备份','backup','next','subtle after btn-sm'),'storage')+
 help('在绿联上如何找到数据？','<p>打开绿联 Docker，在叠应容器详情中查看存储挂载。默认查找 /data 和 /private 两行，对应的卷名通常带项目名前缀。实际位置以挂载信息为准。</p><p>更新时保留原项目和两个卷。网页导出的加密备份只包含数据库，完整备份需停服后同时备份两个卷。配置卷内含密钥，请勿共享。</p>')
}
function about(){
 return stack(card('叠应同步',dl([['服务版本',`<span class="mono">${esc(release)}</span>`],['源码提交',`<span class="mono">${esc(version.slice(0,12))}</span>`],['AGPL-3.0-only',/^[a-f0-9]{40}$/.test(version)?`<a href="https://github.com/chengslog/layolink-server/tree/${version}" rel="noreferrer" target="_blank">获取对应源码</a>`:'开发构建'],['启动时间',fmt(state.started)],['最近访问',fmt(state.last)],['数据来源',state.migrated?'旧卷只读迁移':'当前数据卷'],['同步协议','版本 2'],['本机管理','仅限局域网 IPv4'],['远程管理',state.remote?remoteBadge(state.remote):'未配置'],['公网 HTTPS 端口',`<span class="mono">${esc(state.port)}</span>`]]))+storageCard())
}
function restore(){
 return stack(card('恢复数据库',`<form data-form="restore"><p>这会覆盖当前数据库，撤销全部设备令牌、重置游标并冻结未决写回。恢复前会自动保留一份加密副本。</p>
 ${field('选择 .age 文件','file','file','required accept=".age"')}${field('原备份口令','pass','password','required autocomplete="off"')}
 <label class="check"><input type="checkbox" required name="confirm" value="RESTORE"><span>已暂停所有客户端，确认覆盖当前数据库，随后将重新配对。远程管理也将停用。</span></label>${primary('校验并恢复','btn-lg')}</form>`))
}
function security(){
 const r=state.remote
 return stack(block(line('security','修改管理密码','','change')+(r?line('services','远程管理',r.ready?r.public:r.suspended?'需在本机重新确认':'独立域名 · 密码与通行密钥','remote',remoteBadge(r)):''))+
 card('局域网登录',dl([['管理入口','仅限局域网 IPv4'],['连续无操作','30 分钟后退出'],['最长登录时间','8 小时']]))+button('退出登录','logout','','full ghost btn-md'))
}
function change(){
 return stack(card('更新管理员凭据',`<form data-form="password">${password()}${newPass('新管理密码','next')}${repeatPass()}<p>其他会话将退出，原恢复码失效。远程管理将停用，通行密钥需重新绑定。</p>${primary('修改并生成新恢复码','btn-lg')}</form>`))
}


const renderers={remote:remoteManagement,apps:appManagement,overview,devices,pair,device,handoff,services,route,template,editService,confirmService,legacy,cert,certDetail,config,ports:portView,system,diagnostics,security,restore,backup,schedule,about,change}
const formPages=['apps','editService','confirmService','pair','config','schedule','restore','change']
function setStale(){
 if(statusStale||!csrf||!state)return
 statusStale=true
 renderStaleBanner()
 if(page==='apps')updateAppStatus()
 if(['overview','devices','device'].includes(page))repaint()
}
async function refresh(touch=false,preserve=false){
 const ticket=csrf,seq=++refreshID,from=current
 let data
 try{data=await api('status',{touch})}
 catch(err){
  if(ticket===csrf&&seq===refreshID){if(isRemote)signOut();else setStale()}
  throw err
 }
 if(ticket!==csrf||!csrf||seq!==refreshID)return
 if(preserve&&(!touch&&(busy||modal.open&&page!=='apps')||current!==from))return
 const changed=statusStale||JSON.stringify(data)!==JSON.stringify(state)
 lastCheck=Date.now()
 statusStale=false
 renderStaleBanner()
 state=data
 if(!preserve){paint();return}
 if(page==='apps'){updateAppStatus();return}
 if(!changed||formPages.includes(page)||app.querySelector('[role=combobox][aria-expanded=true]'))return
 repaint()
}
function repaint(){
 const expanded=[...app.querySelectorAll('details[open] summary')].map(n=>n.textContent)
 const activeEl=document.activeElement
 const focused=activeEl?.dataset.do
 const combo=activeEl?.matches('[role=combobox]')?activeEl.id:''
 const summary=activeEl?.matches('summary')?activeEl.textContent:null
 const y=window.scrollY
 paint()
 for(const el of app.querySelectorAll('details summary')){
  if(expanded.includes(el.textContent))el.parentElement.open=true
  if(summary===el.textContent)el.focus({preventScroll:true})
 }
 if(combo)document.getElementById(combo)?.focus({preventScroll:true})
 if(focused)[...app.querySelectorAll('button[data-do]')].find(n=>n.dataset.do===focused&&n.offsetWidth)?.focus({preventScroll:true})
 window.scrollTo(0,y)
}
async function copyText(value){
 try{await navigator.clipboard.writeText(value);notify('地址已复制')}
 catch{dialog('复制地址','<p>请长按或选中下方地址复制。</p><div class="secret"><code>'+esc(value)+'</code></div>',{mode:'center',size:'s',footer:button('关闭','cancel','','primary btn-md')})}
}
// Older browsers need an explicit height for wrapped lines.
if(!CSS.supports('field-sizing','content')){
 const selector='form[data-form=app-upload] textarea'
 function fitNotes(notes){
  notes.style.height='auto'
  notes.style.height=(notes.scrollHeight+notes.offsetHeight-notes.clientHeight)+'px'
 }
 document.addEventListener('input',e=>{if(e.target.matches(selector))fitNotes(e.target)})
 document.addEventListener('reset',e=>{
  const notes=e.target.querySelector(selector)
  if(notes)notes.style.height=''
 })
 window.addEventListener('resize',()=>{
  const notes=document.querySelector(selector)
  if(notes)fitNotes(notes)
 })
}
// Associate each message with its field, including enhanced Select controls.
// Keep the native constraint engine and give the first invalid field focus.
let errorID=0
function clearFieldError(el){
 const id=el.dataset?.errorId
 if(!id)return
 document.getElementById(id)?.remove()
 const ids=(el.getAttribute('aria-describedby')||'').split(' ').filter(v=>v&&v!==id)
 if(ids.length)el.setAttribute('aria-describedby',ids.join(' '))
 else el.removeAttribute('aria-describedby')
 delete el.dataset.errorId
 el.removeAttribute('aria-invalid')
 pickers.get(el)?.refresh()
}
function fieldError(el,text,focus){
 clearFieldError(el)
 const alert=document.createElement('p')
 alert.className='field-error'
 alert.id=el.dataset.errorId='field-error-'+(++errorID)
 alert.setAttribute('role','alert')
 const host=el.closest('.picker-field,.service-select,label')||el
 host.after(alert)
 alert.textContent=text
 el.setAttribute('aria-invalid','true')
 el.setAttribute('aria-describedby',[el.getAttribute('aria-describedby'),alert.id].filter(Boolean).join(' '))
 pickers.get(el)?.refresh()
 if(focus){
  const target=fieldControl(el)
  target.focus({preventScroll:true})
  target.scrollIntoView({block:'center'})
 }
}
function invalidText(el){
 const v=el.validity
 if(v.valueMissing)return el.type==='checkbox'?'请核对并勾选确认项。':el.type==='file'?'请选择文件。':'请填写此项。'
 if(v.tooShort)return '请至少输入 '+el.minLength+' 个字符。'
 if(v.badInput||v.rangeUnderflow||v.rangeOverflow||v.stepMismatch)return el.min&&el.max?'请输入 '+el.min+' 到 '+el.max+' 之间的整数。':'请输入有效数值。'
 if(el.name==='subdomain')return '请输入一段子域名前缀。可用字母、数字和中间的短横线。'
 return el.validationMessage||'请核对输入格式。'
}
document.addEventListener('invalid',e=>{
 const el=e.target
 if(!el.matches('input,select,textarea')||!el.form)return
 e.preventDefault()
 if(el.id==='service-port'){validateServicePort(el.form,true);return}
 fieldError(el,invalidText(el),el.form.querySelector('input:invalid,select:invalid,textarea:invalid')===el)
},true)
document.addEventListener('input',e=>{
 clearFieldError(e.target)
 if(e.target.form?.querySelector('.error'))e.target.form.querySelector('.error').hidden=true
 if(e.target.closest('form[data-form=service]'))updateServiceForm(e.target)
})
document.addEventListener('change',e=>{
 clearFieldError(e.target)
 if(e.target.closest('form[data-form=service]'))return updateServiceForm(e.target)
 if(e.target.matches('form[data-form=github] [name=auto]')){
  for(const group of e.target.form.querySelectorAll('[data-mode]')){
   group.hidden=group.disabled=(group.dataset.mode==='auto')!==e.target.checked
  }
  return
 }
 if(e.target.id==='log-filter'){filter=e.target.value;logDomain=''}
 else if(e.target.id==='domain-filter')logDomain=e.target.value==='all'?'':e.target.value
 else return
 paint()
 fieldControl(document.getElementById(e.target.id))?.focus({preventScroll:true})
})
async function act(action){
 const [type,ix]=action.split(':')
 if(type.startsWith('remote-'))return remoteAction(type.slice(7),ix)
 if(isRemote&&!['reload','refresh','cancel','dismiss','logout','copy-secret'].includes(type))return remoteNavigate(type)
 if(type.startsWith('feed-'))return feedOperation(type,ix)
 if(type==='back'){back();return}
 if(type==='device')return go('device','',false,{device:state.devices[Number(ix)].id})
 if(type==='route')return go('route',serviceList()[Number(ix)].spec.domain)
 if(type==='cert-main')return state.certificate.configured?go('certDetail',state.certificate.domain):go('config')
 if(type==='choose')return go('editService','',false,{kind:ix})
 if(type==='filter-sync'||type==='filter-cert'){
  filter=type.slice(7)
  logDomain=filter==='cert'?current.arg:''
  go('diagnostics')
  return
 }
 if(type.startsWith('app-'))return appOperation(type.slice(4))
 if(type.startsWith('backup-'))return backupAction(type)
 if(type.startsWith('service-'))return serviceAction(type,ix)
 if(Object.hasOwn(titles,type)){
  if(type==='diagnostics'){filter='all';logDomain=''}
  if(type===page&&Object.hasOwn(tabs,type)){window.scrollTo(0,0);return}
  go(type)
  await refresh(true,true)
  return
 }
 if(type.startsWith('dav-')){await davAct(type);return}
 if(type.startsWith('port-')){portDialog(type,ix);return}
 if(type==='login'||type==='reset'){auth(type);return}
 if(type==='reload'){boot();return}
 if(type==='cancel'||type==='dismiss'){closeModal(true);return}
 if(type==='logout'){await api('logout');signOut();return}
 if(type==='refresh'){await refresh(true,true);notify(page==='ports'?'已刷新本地记录，未连接路由器':'已更新状态');return}
 if(type==='copy-url'||type==='copy-secret'){
  try{await navigator.clipboard.writeText(type==='copy-url'?endpoint():document.querySelector('#once').textContent)}
  catch{if(type==='copy-secret'){document.querySelector('#once').focus();window.getSelection().selectAllChildren(document.querySelector('#once'));modal.querySelector('small').textContent='复制受限，已选中内容。请手动复制并私密保管。';return}throw Error('浏览器未允许复制，请手动复制地址。')}
  if(type==='copy-secret')modal.querySelector('[data-do="copy-secret"] .control-label').textContent='已复制'
  else notify('已复制，请注意剪贴板安全')
  return
 }
 if(type==='add')return go('pair')
 if(type==='renew'){await api('renew');await refresh(true,true);notify('已安排证书检查');return}
 if(type==='previous'){confirmAction(type,'下载恢复前副本','请使用当次恢复时填写的备份口令解密。','下载副本');return}
 if(type==='revoke'||type==='role'){
  const d=state.devices[Number(ix)]
  confirmAction(type,type==='role'?'更改设备权限':'撤销设备',`设备「${esc(d.id)}」${type==='role'?'的未开始预约将失效。有未完成写回时不能变更权限。':'将无法继续同步。若有未完成写回，将冻结等待核对。'}`,
  type==='role'?'保存权限':'确认撤销',`<input type="hidden" name="id" value="${esc(d.id)}">`+(type==='role'?`<div class="picker-field"><label for="edit-role">权限</label><select id="edit-role" name="role">${Object.entries(roles).map(([k,t])=>`<option value="${k}" ${d.role===k?'selected':''}>${t}</option>`).join('')}</select></div>`:''))
  return
 }
 if(type==='freeze'||type==='abandon'){
  const p=state.pending
  confirmAction(type,type==='freeze'?'冻结写回':'解除未执行的写回',`设备「${esc(p.device)}」 · 第 ${p.rev} 版。解除已经落盘的写回会导致重复操作。`,'确认操作',`<input type="hidden" name="id" value="${p.rev}"><input type="hidden" name="request" value="${esc(p.request)}"><label class="check confirm-check"><input name="confirmed" type="checkbox" required><span>${type==='freeze'?'已停止对应设备写回，等待人工核对。':'已核对两台桌面和原同步记录，确认该写回从未执行。'}</span></label>`,{mode:'danger',size:'s'})
 }
}
document.addEventListener('click',async e=>{
 const trig=e.target.closest('button[data-menu-toggle]')
 if(trig){
  if(busy)return
  e.stopPropagation()
  openMenu(trig,false)
  return
 }
 const menuItem=e.target.closest('[role^="menuitem"][data-do]')
 if(menuItem){
  if(busy)return
  const owner=activeMenuTrigger
  closeMenus(false)
  if(owner?.isConnected)owner.focus({preventScroll:true})
  try{await act(menuItem.dataset.do)}catch(err){notify(err.message,true)}
  return
 }
 if(activeMenuTrigger&&!e.target.closest('.more-menu'))closeMenus(false)
 const btn=e.target.closest('button[data-do]');if(!btn||busy)return
 // Let native dialogs restore focus to the launcher on WebKit as well.
 if(document.activeElement!==btn)btn.focus({preventScroll:true})
 const pending=btn.dataset.do==='refresh'
 if(pending){
  if(btn.disabled)return
  btn.disabled=true
  btn.setAttribute('aria-busy','true')
 }
 try{await act(btn.dataset.do)}catch(err){notify(err.message,true)}
 finally{if(pending){btn.disabled=false;btn.removeAttribute('aria-busy')}}
})
document.addEventListener('submit',async e=>{
 e.preventDefault()
 if(busy)return
 const form=e.target,cmd=form.dataset.form,fd=new FormData(form),b=Object.fromEntries(fd)
 // A retry may produce a different server error even if no field changed.
 if(cmd==='service'&&!validateServicePort(form,true))return
 const out=form.querySelector('.error'),submit=form.querySelector('[type=submit]')
 out.hidden=true;busy=true;document.body.setAttribute('aria-busy','true');submit.disabled=true;submit.setAttribute('aria-busy','true')
 const dismiss=modal.querySelectorAll('[data-do=cancel],[data-do=dismiss]')
 dismiss.forEach(el=>el.disabled=true)
 try{
  for(const el of form.querySelectorAll('[data-error-id]'))clearFieldError(el)
  if(cmd.startsWith('remote-')){await remoteSubmit(cmd.slice(7),b,form);return}
  if(['service','serviceRisk','apply','serviceAction'].includes(cmd)){await serviceSubmit(cmd,b,form);return}
  if('repeat' in b&&b.repeat!==(b.next||b.pass||b.password))throw Object.assign(Error('两次输入不一致。'),{field:'repeat'})
  if(cmd==='schedule'){
   b.revision=Number(b.revision)
   if(b.operation==='disable')b.confirmed=true
   else b.keep=Number(b.keep)
  }
  if(cmd==='ports')portPayload(b)
  if(cmd==='configure'){b.wait=Number(b.wait);b.accepted=!!b.accepted}
  if(cmd==='freeze'||cmd==='abandon'||cmd==='webdav')b.confirmed=!!b.confirmed
  delete b.repeat
  let data=cmd==='app-upload'?fd:b
  if(cmd==='restore'){
   data=new FormData()
   for(const k of ['pass','confirm','file'])data.append(k,fd.get(k))
  }
  if(cmd==='ports'||cmd==='schedule'||cmd==='github'){
   // Drop input values immediately, including on a timeout or key mismatch.
   for(const el of form.querySelectorAll('input[type=password]'))el.value=''
  }
  const reply=api(cmd,data,cmd==='backup'||cmd==='previous')
  if(cmd==='ports'){
   fd.delete('sshPassword')
   delete b.sshPassword
  }
  if(cmd==='schedule'){fd.delete('pass');fd.delete('repeat');delete b.pass}
  const result=await reply
  if(result.csrf)csrf=result.csrf
  if(['claim','reset','login'].includes(cmd)){page='overview';current=frame(page);window.history.replaceState({entry:current.id},'')}
  form.reset();closeModal()
  if(cmd==='webdav'&&b.operation==='inspect'){davDialog('enable',result);return}
  if(cmd==='webdav')notify(b.operation==='enable'?'旧入口已启用，请核对防火墙规则':'旧入口已停用')
  else if(result.publisher)appSecret(result.publisher)
  else if(result.recovery)reveal(result.recovery,true)
  else if(result.token)reveal(result.token)
  else if(cmd==='ports')notify(({inspect:'已核对路由器配置和运行状态',open:'已放行并核对规则',close:'已撤销并核对规则',forget:'已移除本地记录'})[b.operation])
  else if(cmd==='schedule')notify(b.operation==='disable'?'已停用，原备份已保留':form.querySelector('input[name=pass]')?'计划已启用，正在首次备份':'备份计划已保存')
  else if(cmd!=='login')notify(({configure:'已保存，正在检查证书',restore:'已恢复，请重新配对设备',backup:'加密备份已生成',revoke:'设备已撤销'})[cmd]||'操作完成')
  if(!['backup','previous'].includes(cmd)){
   await refresh(true,cmd==='github')
   if(cmd==='register')go('devices','',true)
   if(cmd==='password')go('security','',true)
   if(cmd==='schedule'&&page==='schedule')back()
   if(cmd==='restore')go('backup','',true)
   if(cmd==='configure'){go('cert','',true);go('certDetail',state.certificate.domain)}
  }
 }catch(err){
  if(cmd==='service'&&err.field==='port'&&form.isConnected){
   const {port,scheme,ip}=form.elements
   if(port.value===b.port&&scheme?.value===b.scheme&&ip.value===b.ip)showServicePortError(form,err.message,true)
   return
  }
  if(cmd==='ports'){
   for(const el of form.querySelectorAll('input[type=password]'))el.value=''
   const revision=b.revision
   try{
    await refresh(true,true)
    if(state?.ports.book.revision!==revision){
     closeModal()
     notify(err.message,true)
     return
    }
   }catch{ /* keep the previous snapshot and the error below */ }
  }
  const target=err.field&&form.elements.namedItem(err.field)
  if(target&&form.isConnected&&target.type!=='hidden'&&fieldControl(target)?.getClientRects().length){fieldError(target,err.message,true);return}
  out.hidden=false;out.textContent=err.message
  if(out.isConnected)out.scrollIntoView({block:'nearest'});else notify(err.message,true)
 }
 finally{dismiss.forEach(el=>el.disabled=false);busy=false;document.body.removeAttribute('aria-busy');submit.disabled=false;submit.removeAttribute('aria-busy')}
})
function serverVersion(tag,revision){
 const usable=value=>value&&!/^(development|latest|unknown)$/i.test(value)
 if(usable(tag))return tag
 if(!usable(revision))return '开发构建'
 return /^[a-f0-9]{40}$/i.test(revision)?revision.slice(0,12):revision
}
async function boot(){
 try{
  const s=await api('session');isRemote=s.remote===true;version=(s.version||'').trim();release=serverVersion(s.release?.trim(),version);csrf=s.csrf
  if(csrf){window.history.replaceState({entry:current.id},'');await refresh(true)}
  else auth(isRemote||s.claimed?'login':'claim')
 }catch(e){app.innerHTML=`<section class="auth"><div class="authbox">${empty('无法连接管理服务',esc(e.message),'alert',button('重新连接','reload','refresh','primary btn-md'))}</div></section>`}
}
let polling=false
async function poll(){
 if(!csrf||document.hidden)return
 if(lastCheck&&Date.now()-lastCheck>20000&&!isRemote)setStale()
 if(polling||busy||modal.open&&page!=='apps'&&!isRemote)return
 polling=true
 const wasStale=statusStale
 try{await refresh(false,true)}
 catch(err){if(!csrf||!wasStale)notify(csrf?'无法刷新状态，正在重试。':err.message,true)}
 finally{polling=false}
}
setInterval(poll,8000)
setInterval(()=>{if(page==='apps'&&state?.apps?.feeds?.sources.some(s=>s.Checking))poll()},1500)
setInterval(()=>{if(page==='backup'&&(state?.schedule?.running||state?.schedule?.queued))poll()},1500)
document.addEventListener('visibilitychange',poll)
window.addEventListener('online',poll)
window.addEventListener('offline',()=>{if(isRemote)signOut();else setStale()})
window.addEventListener('pagehide',()=>{if(isRemote)signOut();else clearRemoteSecrets()})
window.addEventListener('pageshow',e=>{if(e.persisted)boot()})
boot()

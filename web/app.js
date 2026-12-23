
'use strict'
const app=document.querySelector('#app'), modal=document.querySelector('#modal'), toast=document.querySelector('#toast')
let csrf='', version='', release='', state=null, page='overview', toastTimer, secretTimer, busy=false
const titles={overview:'同步概览',cert:'域名与证书',ports:'NAS 端口',webdav:'WebDAV',devices:'设备配对',diagnostics:'同步诊断',backup:'备份与恢复',security:'管理安全'}
const paths={
 webdav:'M3 6a2 2 0 0 1 2-2h5l2 3h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2zM8 13h8m-3-3 3 3-3 3',
 ports:'M3 7h13m-5-4 5 4-5 4M21 17H8m5 4-5-4 5-4M3 14v6m18-16v6',
 router:'M4 13h16a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-4a2 2 0 0 1 2-2zM6 13V6M18 13V6M6 17h.2M10 17h.2M14 17h4M9 5a5 5 0 0 1 6 0M11 8a2 2 0 0 1 2 0',
 trash:'M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14M10 11v6m4-6v6',
 overview:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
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
 desktop:'M2 4h20v13H2zM8 21h8M12 17v4',alert:'M12 3 2 21h20zM12 9v4m0 4v.2',upload:'M12 16V3M7 8l5-5 5 5M4 15v5h16v-5'
}
const icon=(name,size=19)=>`<svg width="${size}" height="${size}" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[name]}"/></svg>`
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))
const fmt=t=>t?new Date(t).toLocaleString('zh-CN',{hour12:false,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit'}):'暂无记录'
const date=t=>t?new Date(t).toLocaleDateString('zh-CN',{year:'numeric',month:'2-digit',day:'2-digit'}):'尚未签发'
const brand=`<div class="brand"><img src="/logo-horizontal.svg?v=2" alt="叠应同步"></div>`
const roles={writer:'桌面写回',editor:'手机编辑',reader:'只读'}
const message={
 ...portErrors,...davErrors,
 credentials:'验证未通过，请检查密码或一次性代码。',claim_unavailable:'认领码已过期或已被使用。请检查是否已认领，首次安装可在绿联重启容器获取新码。',
 password:'请使用至少 12 个字符的管理密码。',login_required:'会话已失效，请重新登录。',slow_down:'尝试次数过多，请在 5 分钟后再试。',csrf:'会话已更换，请刷新页面后重试。',
 origin:'请从局域网管理地址重新打开页面。',lan_only:'此入口仅允许使用配置的局域网 IP 访问。',dns_config:'请检查域名、解析区、凭据、等待时间和服务协议。密钥必须成对填写。',
 invalid:'请检查输入内容和当前状态。',duplicate:'此设备名称已使用，撤销后的名称也不能重复。',device_name:'设备名称无效，请使用 1 至 64 个字符。',
 issuing:'证书任务正在运行，请稍后查看。',backup_pass:'备份口令至少 12 个字符，且须与管理密码不同。',backup_invalid:'口令错误、备份损坏或数据库格式不兼容。原数据库未替换。',
 pending_restore:'当前有写回或预约，请完成核对再恢复。',backup_size:'该数据库超过 4 GiB，无法通过网页恢复。',too_large:'文件过大。',unavailable:'操作未完成，请在同步诊断中检查卷权限及可用空间。'
}
function notify(text,bad=false){
 toast.textContent=text;toast.className=bad?'bad':'';toast.hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>toast.hidden=true,4300)
}
async function api(cmd,data={},download=false){
 const headers={'X-LayoLink':'1','X-CSRF':csrf}, options=cmd==='session'?{}:{method:'POST',headers}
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
  if(['login_required','csrf'].includes(result.error)){csrf='';state=null;closeModal();auth('login')}
  throw Error(message[result.error]||'操作未完成，请检查输入和服务状态。')
 }
 return result
}
const field=(label,name,type='text',attrs='',help='')=>`<label>${label}<input name="${name}" type="${type}" ${attrs}>${help?`<small>${help}</small>`:''}</label>`
const password=()=>field('管理密码','password','password','required maxlength="256" autocomplete="current-password"')
const newPass=(label,name)=>field(label,name,'password','required minlength="12" maxlength="256" autocomplete="new-password" placeholder="至少 12 个字符"')
const repeatPass=()=>field('再次输入密码','repeat','password','required autocomplete="new-password"')
const errorBox='<p class="error" role="alert" hidden></p>'
const button=(label,action,ico='',cls='')=>`<button type="button" class="${cls}" data-do="${action}">${ico?icon(ico,17):''}${label}</button>`
const badge=(text,kind='')=>`<span class="badge ${kind}">${esc(text)}</span>`
const primary=label=>`${errorBox}<button type="submit" class="primary">${label}</button>`
const info=(title,text,type='')=>`<div class="notice ${type}">${icon(type==='warn'?'alert':'cert',20)}<div><strong>${title}</strong><p>${text}</p></div></div>`
function auth(mode){
 const claim=mode==='claim',reset=mode==='reset'
 app.innerHTML=`<section class="auth"><div class="authbox"><div class="joinBrand"><img src="/logo-vertical.svg?v=2" alt="叠应同步"></div>
 <form data-form="${mode}" class="authform"><h2>${claim?'认领管理后台':reset?'重置管理密码':'欢迎回来'}</h2>
 <p>${claim?'请在绿联 Docker 容器日志中查找一次性认领码，并核对管理证书指纹。有效期为 15 分钟。':reset?'输入上次保存的恢复码。重置后原会话全部退出，将生成新的恢复码。':'使用此 NAS 上创建的管理密码登录。'}</p>
 ${claim||reset?field(claim?'一次性认领码':'恢复码','code','password','required autocomplete="one-time-code"')+newPass(claim?'设置管理密码':'新管理密码','password')+repeatPass():password()}
 ${primary(claim?'认领并登录':reset?'重置并登录':'登录')}
 ${claim?'':button(reset?'返回登录':'忘记密码',reset?'login':'reset','','text')}</form><small class="private">${icon('security',15)} 仅限局域网管理</small></div></section>`
}
function closeModal(){clearTimeout(secretTimer);if(modal.open)modal.close();modal.replaceChildren()}
modal.addEventListener('cancel',e=>{e.preventDefault();if(!busy)closeModal()})
function dialog(title,content){
 closeModal()
 modal.innerHTML=`<div class="top"><h2>${title}</h2>${button('<span class="sr">关闭</span>','cancel','close','icon')}</div>${content}`
 modal.showModal()
}
function reveal(value,recovery=false){
 dialog(recovery?'保存管理员恢复码':'复制设备令牌',`<p>${recovery?'请将恢复码保存到密码管理器。忘记管理密码时可用它重置，使用一次后失效。':'请通过安全通道交给对应设备，勿替换已有的 CX1 配对密钥。令牌无法再次查看。'}</p>
 <div class="secret"><code id="once">${esc(value)}</code>${button('复制','copy-secret','copy')}</div>
 <small>窗口将在 2 分钟后关闭。请勿截图、转发或粘贴到聊天中。</small><div class="actions">${button('已保存','cancel','','primary')}</div>`)
 secretTimer=setTimeout(closeModal,120000)
}
function pairForm(){
 dialog('添加设备',`<form data-form="register">${field('设备名称','id','text','required maxlength="64" placeholder="例如：家中电脑" autocomplete="off"','每台设备单独命名，撤销后名称不可复用。')}
 <label>设备权限<select name="role"><option value="writer">Windows 桌面 · 可写回</option><option value="editor">iPhone · 可编辑</option><option value="reader">只读 · 仅查看</option></select></label>
 ${primary('生成设备令牌')}</form>`)
}
function confirmAction(cmd,title,desc,label,inputs=''){
 dialog(title,`<form data-form="${cmd}"><p>${desc}</p>${inputs}${primary(label)}</form>`)
}
function shell(){
 const nav=items=>items.map(k=>button(titles[k],k,k,'navitem')).join('')
 app.innerHTML=`<div class="layout"><aside>${brand}<nav aria-label="主导航"><h2>工作区</h2>${nav(['overview','devices','diagnostics'])}<h2>服务管理</h2>${nav(['cert','ports','webdav','backup','security'])}</nav>
 <div class="foot"><div class="mini">${icon('security',17)} 局域网管理</div><small>${esc(release)} · 协议 2</small>${button('退出登录','logout','logout','text')}</div></aside>
 <div class="main"><header><div class="headerInner"><div class="crumb">管理后台 <span>/</span> <b id="crumb"></b></div><div class="row">${badge('管理在线','good')}${button('刷新','refresh','refresh','ghost')}${button('<span class="sr">退出登录</span>','logout','logout','mobile icon')}</div></div></header>
 <div class="content"><div class="top page-title"><h1 id="title"></h1><div id="headerAction"></div></div><div id="view"></div></div></div></div>`
}
const active=()=>state.devices.filter(d=>!d.revoked)
const endpoint=()=>`https://${state.certificate.serving||state.certificate.domain}:${state.port}`
const hintStatus=c=>badge(c.busy?'处理中':c.stage,c.stage.includes('失败')?'warn':c.ready?'good':'')
const dl=rows=>`<dl>${rows.map(([k,v])=>`<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>`
const card=(t,body,action='',cls='')=>`<section class="card ${cls}"><div class="top"><h2>${t}</h2>${action}</div>${body}</section>`
const empty=(t,desc,ico)=>`<div class="empty">${icon(ico,31)}<strong>${t}</strong><p>${desc}</p></div>`
const metrics=()=>`<div class="metrics">${[
 ['data','同步版本',state.rev,'已确认 '+state.confirmed+' 版','diagnostics'],
 ['devices','已配对设备',active().length,active().filter(d=>d.role==='writer').length+' 台可写回','devices'],
 ['clock','待确认写回',state.pending?1:0,state.pending?(state.pending.frozen?'已冻结，等待核对':'正在写入'):state.held?'已预约':'无占用','diagnostics'],
 ['cert','证书剩余天数',state.certificate.ready?Math.max(0,Math.ceil((Date.parse(state.certificate.expires)-Date.now())/86400000)):'—',state.certificate.ready?date(state.certificate.expires)+' 到期':'等待签发','cert']
 ].map(([ic,t,n,sub,target])=>`<button class="metric" data-do="${target}"><span>${t}<span class="tile">${icon(ic,17)}</span></span><strong>${n}</strong><small>${sub}</small></button>`).join('')}</div>`
function deviceRows(list,full){
 return list.map(d=>`<div class="device"><span class="tile">${icon(d.role==='editor'?'phone':'desktop')}</span><div class="grow"><b>${esc(d.id)}</b><small>${d.revoked?'已撤销':d.last?'最近访问 '+fmt(d.last):'本次启动后尚无访问'}</small></div>
 ${badge(roles[d.role])}${full&&!d.revoked?`<div class="row">${button('权限','role:'+state.devices.indexOf(d),'','text')}${button('撤销','revoke:'+state.devices.indexOf(d),'','text danger')}</div>`:''}</div>`).join('')
}
function history(n=80){
 const events=state.events.slice(0,n)
 return events.length?`<ol class="events">${events.map(e=>`<li class="${/失败|冲突|存储/.test(e.stage)?'warning':''}"><div class="top"><b>${esc(e.stage)}</b><time>${fmt(e.at)}</time></div><p>${esc(e.msg)}</p></li>`).join('')}</ol>`:empty('暂无事件','证书进度、冲突和恢复结果将显示在这里。','diagnostics')
}
function overview(){
 const c=state.certificate, dev=active()
 return `${metrics()}
 <section class="connection"><div class="grow"><div class="row"><h2>${c.ready?'HTTPS 同步地址':c.busy?'正在申请证书':c.configured?'等待有效证书':'配置同步域名'}</h2>${c.ready?badge('可用','good'):hintStatus(c)}</div>
 <p>${c.ready?esc(endpoint()):c.hint?esc(c.hint):'设置阿里云 DNS 凭据后，服务会自动申请和续签证书。'}</p></div>
 ${c.ready?button('复制同步地址','copy-url','copy','ghost'):button(c.configured?'查看进度':'配置域名与证书','cert','arrow','primary')}</section>
 ${state.pending?info('有一笔写回需要关注','请在同步诊断中核对状态。切勿在另一台电脑重复执行。','warn'):''}
 <div class="grid home">${card('已配对设备',dev.length?deviceRows(dev.slice(0,4),false):empty('尚未配对设备','为每台电脑和手机分别创建一个令牌。','devices'),button('设备管理','devices','arrow','text'))}
 ${card('证书状态',dl([['当前进度',hintStatus(c)],['同步域名',esc(c.domain||'未配置')],['有效期至',date(c.expires)],['下次检查',c.next?fmt(c.next):'待配置']]),button('管理','cert','arrow','text'))}</div>
 ${card('近期动态',history(3),button('全部诊断','diagnostics','arrow','text'))}`
}
function certificate(){
 const c=state.certificate
 return `<div class="grid uneven"><div class="stack">${card('同步域名',`<form data-form="configure">
 ${field('完整域名','domain','text',`required maxlength="253" placeholder="sync.layolink.com" value="${esc(c.domain)}"`,'保留绿联 DDNS 对 AAAA 的更新，此处不含端口和协议。')}
 ${field('阿里云解析区','zone','text',`required maxlength="253" placeholder="layolink.com" value="${esc(c.zone)}"`)}
 <div class="divider"></div><h3>专用 RAM 凭据</h3><p>仅授权该解析区的 AddDomainRecord 和 DeleteDomainRecord。${c.configured?'保留现有凭据时，两项均留空。':''}</p>
 ${field('AccessKey ID','access','password',`autocomplete="off" maxlength="128" ${c.configured?'placeholder="已加密保存"':'required'}`)}
 ${field('AccessKey Secret','secret','password',`autocomplete="new-password" maxlength="128" ${c.configured?'placeholder="已加密保存"':'required'}`)}
 ${field('DNS 传播等待时间（秒）','wait','number',`min="30" max="1800" required value="${c.wait||180}"`,'建议 180 秒。验证超时可增至 600 秒。')}
 <label class="check"><input type="checkbox" required name="accepted" ${c.accepted?'checked':''}><span>我同意 <a href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer noopener">Let's Encrypt 服务协议</a>，授权自动签发和续签，并知悉域名将公开到证书透明度日志。</span></label>
 ${primary('保存并检查证书')}</form>`)}</div>
 <div class="stack"><div id="cert-status">${certificateStatus()}</div>
 ${info('仅使用 DNS-01','只增删本次挑战的 TXT 记录。无需开放 80 或 443，公网只需同步端口。')}
 ${card('签发记录',`<div id="cert-log">${history(6)}</div>`)}</div></div>`
}
function certificateStatus(){
 const c=state.certificate
 return card('自动续签',`<p class="explain">${esc(c.hint||'保存后自动检查。剩余有效期不超过总寿命三分之一时续签。')}</p>${dl([['正在服务',esc(c.ready?c.serving:'未启用')],['有效期至',date(c.expires)],['下次检查',c.next?fmt(c.next):'待配置']])}
 ${c.configured&&!c.busy?button('立即检查','renew','refresh','ghost'):''}` ,hintStatus(c))
}
function devices(){
 return `${card('设备列表',state.devices.length?deviceRows(state.devices,true):empty('添加第一台设备','请选择对应的设备类型，每台设备使用独立令牌。','devices'),button('添加设备','add','plus','primary'))}
 ${info('配对顺序','空库只由一台资料完整的桌面初始化，再连接另一台桌面和 iPhone。原库升级请沿用旧令牌。撤销不会远程抹除设备已下载的数据。')}
 ${state.certificate.ready?card('客户端地址',`<div class="row"><code class="grow">${esc(endpoint())}</code>${button('复制','copy-url','copy')}</div>`):''}`
}
function diagnostics(){
 const p=state.pending, held=state.held
 return `${metrics()}<div class="grid">${card('写回互斥',dl([['当前状态',p?(p.frozen?'已冻结':'等待写回确认'):held?'已预约':'可用'],['负责设备',esc(p?.device||held?.device||'无')],['目标版本',p?.rev||held?.rev||'无'],['待核对原生变更',state.origins],['预约到期',held?fmt(held.expires):'无']])+
 (p?`<div class="explain">${p.frozen?'已写入时，请在桌面桥核对回读结果。仅在确认从未写入时才能解除。':'中断的写回不会自动转交。请先由原设备核对，设备丢失时可冻结。'}</div>${button(p.frozen?'核实并解除':'冻结写回',p.frozen?'abandon':'freeze','','ghost danger')}`:''))}
 ${card('服务信息',dl([['运行版本',esc(release)],['源码提交',esc(version.slice(0,12))],['启动时间',fmt(state.started)],['最近访问',fmt(state.last)],['数据来源',state.migrated?'旧卷只读迁移':'当前数据卷'],['同步协议','版本 2']]))}</div>
 ${card('脱敏事件日志',history(),'<small>本次启动 · 最近 80 条</small>')}`
}
function backup(){
 return `<div class="grid">${card('下载加密备份',`<p>保存 SQLite 快照，包括同步记录、设备摘要与写回状态。管理密码、RAM 凭据和证书不在备份中。</p><form data-form="backup">${newPass('独立备份口令','pass')}${field('再次输入口令','repeat','password','required autocomplete="new-password"')}${primary('下载加密备份')}</form>`)}
 ${card('从备份恢复',`<p>仅限灾备。恢复后将撤销全部设备令牌、重置游标并冻结未决写回。旧项目升级请用只读迁移。</p>
 <form data-form="restore">${field('选择 .age 文件','file','file','required accept=".age"')}${field('原备份口令','pass','password','required autocomplete="off"')}
 <label class="check"><input type="checkbox" required name="confirm" value="RESTORE"><span>已暂停所有客户端，确认覆盖当前数据库，随后将重新配对。</span></label>${primary('校验并恢复')}</form>`)}</div>
 ${state.previous?card('恢复前的副本','<p>仅保留最近一次恢复前的数据库，使用当次恢复时的备份口令解密。</p>',button('下载副本','previous','backup','ghost')):''}
 ${info('请单独保管备份口令','备份使用 age 加密。请将文件和口令分开保存。恢复前会自动生成加密副本，保存在私有配置卷中。')}`
}
function security(){
 return `<div class="grid">${card('修改管理密码',`<form data-form="password">${password()}${newPass('新管理密码','next')}${repeatPass()}${primary('修改并生成新恢复码')}</form>`)}
 <div class="stack">${info('管理入口','只允许局域网 IPv4 访问。请勿将管理端口转发到公网。首次访问时核对容器日志中的 SHA-256 指纹。')}
 ${card('会话与恢复码','<p>登录后日常操作无需重复输入管理密码。30 分钟无操作或登录满 8 小时需要重新登录。修改密码会退出其他会话，原恢复码同时失效。</p>',button('退出登录','logout','logout','ghost'))}</div></div>`
}
const renderers={overview,cert:certificate,ports:portView,webdav:davView,devices,diagnostics,backup,security}
function paint(){
 if(!document.querySelector('#view'))shell()
 document.querySelector('#title').textContent=titles[page]
 document.querySelector('#crumb').textContent=titles[page]
 document.querySelector('#headerAction').innerHTML=page==='ports'?portHeader():page==='overview'?button('添加设备','add','plus','primary'):''
 document.querySelectorAll('.navitem').forEach(b=>b.setAttribute('aria-current',b.dataset.do===page?'page':'false'))
 document.querySelector('#view').innerHTML=renderers[page]()
}
async function refresh(touch=false,preserve=false){
 const ticket=csrf
 const data=await api('status',{touch})
 if(ticket!==csrf||!csrf)return
 const samePorts=state?.ports?.book?.revision===data.ports?.book?.revision&&(page==='ports'||page==='webdav'&&JSON.stringify(state?.webdav)===JSON.stringify(data.webdav))
 state=data
 if(preserve&&samePorts)return
 if(preserve&&page==='cert'&&document.querySelector('#cert-status')){
  document.querySelector('#cert-status').innerHTML=certificateStatus()
  document.querySelector('#cert-log').innerHTML=history(6)
 }else if(!preserve||['overview','diagnostics','devices','ports','webdav'].includes(page))paint()
}
async function act(action){
 const [type,ix]=action.split(':')
 if(Object.hasOwn(titles,type)){page=type;paint();window.scrollTo(0,0);await refresh(true,true);return}
 if(type.startsWith('dav-')){await davAct(type);return}
 if(type.startsWith('port-')){portDialog(type,ix);return}
 if(type==='login'||type==='reset'){auth(type);return}
 if(type==='cancel'){closeModal();return}
 if(type==='logout'){await api('logout');csrf='';state=null;page='overview';auth('login');return}
 if(type==='refresh'){await refresh(true,true);notify(page==='ports'?'已刷新本地记录，未连接路由器':'已更新状态');return}
 if(type==='copy-url'||type==='copy-secret'){
  try{await navigator.clipboard.writeText(type==='copy-url'?endpoint():document.querySelector('#once').textContent)}
  catch{if(type==='copy-secret'){document.querySelector('#once').focus();window.getSelection().selectAllChildren(document.querySelector('#once'));modal.querySelector('small').textContent='复制受限，已选中内容。请手动复制并私密保管。';return}throw Error('浏览器未允许复制，请手动复制地址。')}
  if(type==='copy-secret')modal.querySelector('[data-do="copy-secret"]').textContent='已复制'
  else notify('已复制，请注意剪贴板安全')
  return
 }
 if(type==='add'){pairForm();return}
 if(type==='renew'){await api('renew');await refresh(true,true);notify('已安排证书检查');return}
 if(type==='previous'){confirmAction(type,'下载恢复前副本','请使用当次恢复时填写的备份口令解密。','下载副本');return}
 if(type==='revoke'||type==='role'){
  const d=state.devices[Number(ix)]
  confirmAction(type,type==='role'?'更改设备权限':'撤销设备',`设备「${esc(d.id)}」${type==='role'?'的未开始预约将失效。有未完成写回时不能变更权限。':'将无法继续同步。若有未完成写回，将冻结等待核对。'}`,
  type==='role'?'保存权限':'确认撤销',`<input type="hidden" name="id" value="${esc(d.id)}">`+(type==='role'?`<label>权限<select name="role">${Object.entries(roles).map(([k,t])=>`<option value="${k}" ${d.role===k?'selected':''}>${t}</option>`).join('')}</select></label>`:''))
  return
 }
 if(type==='freeze'||type==='abandon'){
  const p=state.pending
  confirmAction(type,type==='freeze'?'冻结写回':'解除未执行的写回',`设备「${esc(p.device)}」 · 第 ${p.rev} 版。解除已经落盘的写回会导致重复操作。`,'确认操作',`<input type="hidden" name="id" value="${p.rev}"><input type="hidden" name="request" value="${esc(p.request)}"><label class="check"><input name="confirmed" type="checkbox" required>${type==='freeze'?'已停止对应设备写回，等待人工核对。':'已核对两台桌面和原同步记录，确认该写回从未执行。'}</label>`)
 }
}
document.addEventListener('click',async e=>{
 const btn=e.target.closest('button[data-do]');if(!btn||busy)return
 try{await act(btn.dataset.do)}catch(err){notify(err.message,true)}
})
document.addEventListener('submit',async e=>{
 e.preventDefault()
 if(busy)return
 const form=e.target,cmd=form.dataset.form,fd=new FormData(form),b=Object.fromEntries(fd)
 const out=form.querySelector('.error'),submit=form.querySelector('[type=submit]')
 out.hidden=true;busy=true;document.body.setAttribute('aria-busy','true');submit.disabled=true;submit.setAttribute('aria-busy','true')
 try{
  if('repeat' in b&&b.repeat!==(b.next||b.pass||b.password))throw Error('两次输入不一致。')
  if(cmd==='ports')portPayload(b)
  if(cmd==='configure'){b.wait=Number(b.wait);b.accepted=!!b.accepted}
  if(cmd==='freeze'||cmd==='abandon'||cmd==='webdav')b.confirmed=!!b.confirmed
  delete b.repeat
  let data=b
  if(cmd==='restore'){
   data=new FormData()
   for(const k of ['pass','confirm','file'])data.append(k,fd.get(k))
  }
  if(cmd==='ports'){
   // Drop input values immediately, including on a timeout or key mismatch.
   for(const el of form.querySelectorAll('input[type=password]'))el.value=''
  }
  const reply=api(cmd,data,cmd==='backup'||cmd==='previous')
  if(cmd==='ports'){
   fd.delete('sshPassword')
   delete b.sshPassword
  }
  const result=await reply
  if(result.csrf)csrf=result.csrf
  if(['claim','reset','login'].includes(cmd))page='overview'
  form.reset();closeModal()
  if(cmd==='webdav'&&b.operation==='inspect'){davDialog('enable',result);return}
  if(cmd==='webdav')notify(b.operation==='enable'?'已启用 WebDAV 转发，请核对防火墙规则':'已停用 WebDAV 转发')
  else if(result.recovery)reveal(result.recovery,true)
  else if(result.token)reveal(result.token)
  else if(cmd==='ports')notify(({inspect:'已核对路由器配置和运行状态',open:'已放行并核对规则',close:'已撤销并核对规则',forget:'已移除本地记录'})[b.operation])
  else if(cmd!=='login')notify(({configure:'已保存，正在检查证书',restore:'已恢复，请重新配对设备',backup:'加密备份已生成',revoke:'设备已撤销'})[cmd]||'操作完成')
  // Downloading does not change any form. A late status render would clear
  // the restore file chosen immediately after saving a backup.
  if(cmd!=='backup'&&cmd!=='previous')await refresh(true)
 }catch(err){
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
  out.hidden=false;out.textContent=err.message;if(!out.isConnected)notify(err.message,true)
 }
 finally{busy=false;document.body.removeAttribute('aria-busy');submit.disabled=false;submit.removeAttribute('aria-busy')}
})
async function boot(){
 try{
  const s=await api('session');version=s.version;release=s.release&&s.release!=='development'?s.release:version==='development'?'测试版本':version.slice(0,7);csrf=s.csrf
  if(csrf)await refresh(true)
  else auth(s.claimed?'login':'claim')
 }catch(e){app.innerHTML=`<div class="empty"><h2>无法连接管理服务</h2><p>${esc(e.message)}</p><a href="/">重新连接</a></div>`}
}
setInterval(async()=>{
 if(!csrf||busy||modal.open||document.hidden)return
 try{await refresh(false,true)}catch(err){notify(err.message,true)}
},8000)
boot()

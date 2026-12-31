'use strict'
// All targets are determined by the validated server-side preview. Only the
// confirmation ticket, not the editable target values, is sent on approval.
const serviceErrors={
 route_setup:'请先配置同步域名，等主证书生效后再添加转发。',route_name:'请填写不超过 40 个字的服务名称。',
 route_domain:'请填写一个子域名前缀，只能使用字母、数字和中划线。同步域名保留给叠应使用。',
 route_target:'请填写 NAS 同一网段的内网 IPv4 地址，不能使用网关、网络地址或广播地址。',route_kind:'请核对服务类型和内网协议。WebDAV 仅支持 HTTPS。',
 route_port:'该内网端口不符合转发要求。请核对业务服务的监听设置，请勿转发管理后台。',route_duplicate:'该域名已有服务，请换一个前缀，或在原服务中修改。',
 route_limit:'最多添加 24 条转发，请先移除不再使用的服务。',route_busy:'另一项检查正在进行，请稍后重试。',
 route_stale:'本次检查已过期或规则有变化，请返回重新检查。',route_storage:'无法读取转发规则。请检查原项目的配置卷、内网地址和公网端口。',
 route_exposed:'该端口已有公网放行或路由器状态待核对。请先在防火墙核对并关闭对应规则。',route_private:'这个端口是转发的内网目标，不能同时直接放行。',
 route_pin:'内网证书已更换或过期。访问已暂停，请检查服务并重新核对指纹。',route_offline:'未能连接内网服务。请确认服务已启动，核对实际监听地址、端口和协议，并确认 NAS 能访问它。',
 route_response:'内网服务返回了错误或不支持的跳转。请核对服务的外部访问地址。',route_manual:'没有查到指向同步域名的 CNAME，请核对记录并等待解析更新。',
 route_permission:'权限不足。请检查解析区的 DescribeDomainRecords、AddDomainRecord 授权，或改用手动解析。',route_dns:'无法确认阿里云解析结果。请先核对云解析记录和凭据，再检查服务。',
 route_conflict:'已有同名解析，已停止操作。请换一个子域名或核对原记录，已有记录会保留。',
 route_base:'请先处理此解析区的转发规则，再更换同步域名或解析区。可以单独更新凭据。',
 route_cleanup:'仍有未清理的验证记录。请核对 DeleteDomainRecord 权限，在证书详情中重试清理。'
}
const missing=target=>stack(block(line('refresh','记录已变更','返回列表重新查看',target)))
const serviceURL=r=>'https://'+r.public+'/'
const localURL=s=>s.scheme+'://'+s.ip+':'+s.port
// Leave a natural break before the port so its digits stay together on phones.
const previewAddress=url=>esc(url).replace(/:\d+\/?$/,'<wbr><span class="url-port">$&</span>')
const syncName=()=>state.certificate.serving||state.certificate.domain
const useLegacy=()=>state.webdav.issue!=='unmapped'
const templateName=k=>k==='webdav'?'绿联 WebDAV':'通用 Web 服务'
function routeState(r){
 if(!r.spec.enabled)return r.cleanup?badge('待清理','warn'):badge('已停用')
 if(r.problem)return badge('需检查','warn')
 if(r.certificate.failed)return badge(r.ready?'续签需检查':'签发失败',r.ready?'warn':'bad')
 if(r.ready)return badge('已启用','good')
 return badge(r.certificate.busy?'签发中':'待签发','blue')
}
function serviceRow(a){
 return `<div class="service-row">
 <button type="button" class="service-main" data-do="${a.action}">
 ${tile(a.ic,a.tone||'')}<span class="grow"><span class="service-title"><b>${esc(a.title)}</b>${a.tag||''}</span><small>${esc(a.address)}</small></span>
 <span class="destination"><b>${esc(a.target)}</b><small>${esc(a.scheme)}</small></span>
 <span class="service-state">${a.status}</span>${more()}</button>
 <div class="service-tools">${a.copy?iconBtn('复制'+a.title+'地址',a.copy,'copy','subtle btn-sm'):'<span></span>'}
 ${a.op?button(a.op.label,a.op.key,'','subtle service-toggle btn-sm'):'<span></span>'}</div></div>`
}
function services(){
 const c=state.certificate, w=state.webdav, rules=serviceList()
 const ready=certified(c)
 const alias=state.port
 let rows=serviceRow({action:'cert-main',ic:'handoff',title:'叠应同步',address:syncName()?syncName()+':'+alias:'尚未设置同步域名',target:'内置服务',scheme:'共享端口 · 受保护',tag:tag('内置'),status:ready?badge('已启用','good'):badge(c.busy?'签发中':'待配置','warn'),copy:ready?'copy-url':''})
 rows+=rules.map((r,i)=>serviceRow({action:'route:'+i,ic:r.spec.kind,title:r.spec.name,address:r.public,target:r.spec.ip+':'+r.spec.port,scheme:r.spec.scheme.toUpperCase()+(r.spec.websocket?' · WebSocket':''),status:routeState(r),copy:'service-copy:'+i,op:r.spec.enabled?{label:'停用',key:'service-off:'+i}:{label:'启用',key:'service-on:'+i}})).join('')
 let legacyRow=''
 if(useLegacy()){
  legacyRow=serviceRow({action:'legacy',ic:'webdav',title:'WebDAV 独立端口',address:w.public||'独立端口 '+w.port,target:w.target||'待核对',scheme:'HTTPS · 独立端口',tag:tag('旧入口'),tone:'neutral',status:w.issue||w.problem?badge('需检查','warn'):w.ready?badge('已启用','good'):badge('未启用'),copy:w.public?'dav-copy':''})
 }
 const shared=caption('服务转发','HTTPS · '+alias)
 const create=ready&&!state.services.broken?button('添加服务','template','plus','primary btn-md'):''
 const heads=`<div class="service-heads"><span>服务与公网地址</span><span>内网目标</span><span>状态</span><span>操作</span></div>`
 const extra=state.services.broken?info('转发列表异常',serviceErrors.route_storage,'warn'):!ready?line('cert','准备共享入口',c.configured?'查看证书进度':'配置同步域名与证书','cert-main'):''
 return (extra?block(extra):'')+card(shared,heads+`<div class="service-list">${rows}${legacyRow}</div>`,create,'service-card')+
 `<div class="grid shortcuts">${block(line('cert','域名与证书',c.configured?('管理 '+(rules.length+1)+' 个域名'):'配置解析与自动续签','cert'))}${block(line('router','防火墙','管理独立 IPv6 端口','ports'))}</div>`+
 help('哪些服务可以共用端口？',`<p>绿联 WebDAV、网页和 API 通过不同域名使用同一个 HTTPS 端口。公网 IPv6 请求按域名转到指定的内网 IPv4 服务。请先在目标服务开启登录验证并限制访问权限。</p><p>叠应自己的管理、同步和旧监听端口禁止转发。9443 等敏感端口若未被这些入口占用，需由局域网管理员逐次确认风险，再检查和启用。普通业务端口直接检查。</p><p>新服务无需增加容器或路由器端口。使用独立 TCP 或 UDP 的服务需要原生 IPv6 和单独的防火墙规则。</p>`)
}
function serviceActions(i,enabled){
 const remove='service-remove:'+i
 const danger=enabled?button('停用此服务','service-off:'+i,'','btn-md'):button('移除服务',remove,'','danger btn-md')
 const edit=button('编辑服务','service-edit:'+i,'edit','ghost btn-md')
 const activate=enabled?'':button('检查并启用','service-on:'+i,'','primary btn-md')+
  moreMenu('service-detail',[{label:'移除服务',action:remove,ico:'trash',danger:true}],'btn-md','更多服务操作')
 return `<footer class="service-actions" role="group" aria-label="服务操作">${danger}<div class="service-main-actions">${edit}${activate}</div></footer>`
}
function route(){
 const i=serviceList().findIndex(r=>r.spec.domain===current.arg)
 if(i<0)return missing('services')
 const r=serviceList()[i],s=r.spec,cert=r.certificate
 const issue=r.problem?message[r.problem]:r.cleanup?message.route_cleanup:cert.failed?cert.hint:''
 return stack(card(esc(s.name),`<div class="address"><code>${previewAddress(serviceURL(r))}</code>${iconBtn('复制服务地址','service-copy:'+i,'copy','subtle btn-sm')}</div>
 ${issue?info('需要处理',esc(issue),'warn'):''}${dl([['内网服务',esc(localURL(s))],['服务类型',templateName(s.kind)+(s.websocket?' · WebSocket':'')],['域名解析',esc(state.certificate.domain)+' · CNAME'],['上次本地检查',s.checked?fmt(s.checked):'待检查'],['公网验证','请用手机流量测试']])}
 ${serviceActions(i,s.enabled)}`,routeState(r),'service-detail')+
 block(line('cert','公网证书',cert.ready?'有效至 '+date(cert.expires):cert.stage,'service-cert:'+i))+
 (s.fingerprint?help('内网 HTTPS 证书',`<p>有效至 ${date(s.expires)}，更换后需要重新核对。</p><code>SHA-256<br>${esc(s.fingerprint)}</code>`):'')+
 help('如何验证外网访问？','<p>关闭手机 Wi-Fi，在有 IPv6 的移动网络中访问上方地址。'+(s.kind==='webdav'?'用绿联账号登录 WebDAV 客户端，列出目录，再上传、改名和下载一个测试文件。':'确认登录、页面跳转和实际功能可用。')+' 本地检查无法判断外网是否已放行。</p>'))
}
function template(){
 return stack(card('选择服务类型',
 line('webdav','绿联 WebDAV','使用绿联账号访问文件','choose:webdav')+
 line('web','通用 Web 服务','网站、相册、API 或 WebSocket','choose:web'))+
 help('共享入口如何工作？','<p>域名分别指向现有的同步地址，叠应根据域名选择内网服务和证书。同步服务始终保留原地址。</p><p>请勿转发管理端口。要在外网管理叠应，请从可信局域网的「管理安全 → 远程管理」配置独立域名并绑定通行密钥。</p>'))
}
function servicePortMessage(reason,port,kind){
 switch(reason){
 case 'invalid':return '请输入 1 到 65535 之间的整数作为内网端口。'
 case 'http_response':return '端口 '+port+' 返回了明文 HTTP 响应，无法建立 HTTPS 连接。请核对业务服务的协议和 HTTPS 监听端口。'
 case 'admin':return port+' 是叠应保留的管理端口，不能通过公网域名转发。如需远程登录，请在可信局域网进入「管理安全 → 远程管理」配置独立域名。'
 case 'sync':return port+' 是叠应保留的同步端口，不能作为内网目标。请核对业务服务实际监听的端口。'
 case 'self':return '目标使用叠应自身的证书，不能转发。请核对内网地址和实际端口映射。'
 case 'risk':return port+' 是敏感端口。请先核对目标的登录保护和访问权限，确认风险后才会检查。'
 case 'webdav':return port+' 仅供 WebDAV 转发。若要访问文件，请选择「绿联 WebDAV」并核对其 HTTPS 端口。'
 case 'reserved':return port+' 是受保护的保留端口，不能转发。请核对目标是否为允许公开访问的业务服务。'
 case 'restricted':return '1024 以下仅支持 HTTP 的 80 端口和 HTTPS 的 443 端口。请核对业务服务的监听设置。'
 case 'protocol':
  if(kind==='webdav')return 'WebDAV 仅支持 HTTPS。请核对绿联「文件服务」中的 WebDAV HTTPS 端口。'
  return '端口 '+port+' 仅支持 '+(port===80?'HTTP':'HTTPS')+'。请核对业务服务实际使用的协议和端口。'
 default:return serviceErrors.route_port
 }
}
function servicePortReason(value,scheme,kind){
 const port=Number(value)
 if(!/^\d+$/.test(value)||port<1||port>65535)return 'invalid'
 // Older servers do not publish portRules. Keep their final check authoritative.
 const rules=state.services.portRules
 let rule=rules?.[port]
 if(!rules){
  if(port===18444||port===Number(location.port))return 'admin'
  if(port===Number(state.port))return 'sync'
  if(state.ports?.reserved?.includes(port))return 'reserved'
  rule=({80:'http',443:'https',5006:'webdav'})[port]
 }
 if(rule==='http'||rule==='https')return scheme===rule?'':'protocol'
 if(rule==='webdav'&&kind==='webdav')return ''
 return rule||(port<1024?'restricted':'')
}
function showServicePortError(form,text,focus=false){
 const port=form.elements.port,alert=form.querySelector('#service-port-error')
 form.querySelector('#service-port-hint').hidden=!!text
 alert.hidden=!text
 if(alert.textContent!==text)alert.textContent=text
 port.setAttribute('aria-describedby',text?alert.id:'service-port-hint')
 if(text)port.setAttribute('aria-invalid','true')
 else port.removeAttribute('aria-invalid')
 if(form.elements.manualDNS.value==='manual')updateServiceDNS(form)
 if(focus){port.focus({preventScroll:true});port.scrollIntoView({block:'center'})}
}
function validateServicePort(form,required=false){
 const {port,scheme}=form.elements
 const reason=(port.value||required)?servicePortReason(port.value,scheme?.value||'https',current.kind):''
 const hint=form.querySelector('#service-port-hint')
 hint.dataset.normal??=hint.textContent
 const sensitive=reason==='risk'
 hint.classList.toggle('sensitive',sensitive)
 hint.textContent=sensitive?servicePortMessage(reason,Number(port.value),current.kind):hint.dataset.normal
 const text=reason&&!sensitive?servicePortMessage(reason,Number(port.value),current.kind):''
 port.setCustomValidity(text)
 showServicePortError(form,text,required&&!!text&&form.querySelector(':invalid')===port)
 return !text
}
function editService(){
 const c=state.certificate,rule=current.editing?serviceList().find(r=>r.spec.domain===current.arg):null
 if(current.editing&&!rule)return missing('services')
 const dav=current.kind==='webdav', old=state.webdav
 const legacyPort=old.target?.split(':').at(-1)
 const s=rule?.spec||{name:dav?'绿联 WebDAV':'',domain:dav?'webdav':'',ip:state.services.nas,port:dav?legacyPort||5006:'',scheme:'https'}
 const prefix=rule?s.domain.split('.')[0]:s.domain
 const selected=(k,v)=>k===v?' selected':''
 const hostAttrs='required maxlength="63" pattern="[a-zA-Z0-9][a-zA-Z0-9\\-]*" autocomplete="off" autocapitalize="none" spellcheck="false"'
 return stack(`<form data-form="service" data-draft class="service-form">
 ${card('公网入口',`${field('服务名称','name','text',`value="${esc(s.name)}" required maxlength="40" autocomplete="off" placeholder="例如，家庭相册"`)}
 <label>子域名<span class="suffix"><input type="text" name="subdomain" ${hostAttrs} value="${esc(prefix)}" placeholder="photos" ${rule?'readonly':''}><span>.${esc(c.zone)}</span></span></label>
 <output id="full-url" aria-live="polite"></output>`,tag('HTTPS · '+state.port,'blue'))}
 ${card('内网目标',`<div class="service-target"><div class="host-pair">${field('IPv4 地址','ip','text',`value="${esc(s.ip)}" maxlength="15" placeholder="192.168.7.21" autocomplete="off" required`)}
 ${field('端口','port','text',`id="service-port" value="${esc(s.port)}" required inputmode="numeric" pattern="[0-9]+" autocomplete="off" aria-describedby="service-port-hint" placeholder="实际端口"`)}</div>
 <p id="service-port-hint" role="status">${dav?'请核对绿联「文件服务」中 WebDAV 的 HTTPS 端口。':'请填写业务服务实际监听的内网端口。不要转发管理后台。'}</p>
 <p id="service-port-error" class="ds-error-banner" role="alert" hidden></p></div>
 ${dav?'':`<div class="service-select"><label for="service-scheme">内网协议</label><select id="service-scheme" name="scheme"><option value="https"${selected(s.scheme,'https')}>HTTPS</option><option value="http"${selected(s.scheme,'http')}>HTTP</option></select></div><label class="check"><input type="checkbox" name="websocket" ${s.websocket?'checked':''}>允许 WebSocket 长连接</label>`}`,tag(templateName(current.kind)))}
 ${card('域名解析',`<div class="service-select"><label for="service-dns">解析方式</label><select id="service-dns" name="manualDNS" aria-describedby="dns-hint"><option value="auto" ${s.manualDNS?'':'selected'}>自动添加或沿用 CNAME</option><option value="manual" ${s.manualDNS?'selected':''}>手动添加 CNAME</option></select></div><p id="dns-hint"></p>`)}
 <div class="submit-row">${errorBox}<button class="primary control btn-lg" type="submit">检查并预览${icon('arrow',16)}</button></div></form>`)
}
function updateServiceForm(changed){
 const form=app.querySelector('form[data-form=service]')
 if(!form)return
 if(changed)form.querySelector('.submit-row .error').hidden=true
 if(!changed||['port','scheme','ip'].includes(changed.name))validateServicePort(form)
 if(!changed||changed.name==='subdomain'){
  const label=form.elements.subdomain.value.trim().toLowerCase()
  form.querySelector('#full-url').innerHTML=label?previewAddress('https://'+label+'.'+state.certificate.zone+':'+state.port+'/'):'填写后显示完整外网地址'
 }
 if(!changed||['manualDNS','subdomain'].includes(changed.name))updateServiceDNS(form)
}
function updateServiceDNS(form){
 const hint=form.querySelector('#dns-hint'),c=state.certificate
 if(form.elements.manualDNS.value!=='manual'){
  hint.textContent='确认启用后才会添加指向 '+c.domain+' 的记录。已有记录不会被覆盖。'
 }else if(!form.querySelector('#service-port-error').hidden){
  hint.textContent='请先核对内网目标，暂勿修改解析记录。'
 }else{
  const label=form.elements.subdomain.value.trim().toLowerCase()
  hint.textContent='在阿里云添加 CNAME，主机记录填 '+(label||'子域名前缀')+'，记录值填 '+c.domain+'。完成后再检查。'
 }
}
function servicePath(external,target){
 return `<div class="path-preview"><span>公网地址</span><code>${previewAddress(external)}</code>${icon('arrow',17)}<span>内网目标</span><code>${previewAddress(target)}</code></div>`
}
function confirmService(){
 const p=current.preview
 if(!p)return missing('services')
 const s=p.spec,secure=s.scheme==='https',badRequest=s.kind==='web'&&p.status===400
 const dns={add:'新增 CNAME',existing:'沿用 CNAME',manual:'已核对手动解析'}[p.dns]
 return stack(`<form class="service-form" data-form="apply">
 ${card(esc(s.name),`${servicePath('https://'+p.public+'/',localURL(s))}
 ${dl([['本地检查',s.kind==='webdav'?'要求绿联登录':'HTTP '+p.status],['域名解析',dns+' → '+esc(p.base)],['公网证书','自动申请与续签']])}`,badRequest?badge('需核对响应','warn'):badge('本地检查通过','good'))}
 ${badRequest?info('目标拒绝了检查请求','请返回核对内网协议、实际监听端口和服务允许的域名。确认能正常访问业务服务后再启用。','warn'):''}
 ${p.sensitive?info('敏感端口 · '+s.port,'检查结果无法证明访问控制有效。请确认只公开预期的业务服务，并核对匿名用户不能访问受限内容。','warn'):''}
 ${secure?card('核对内网证书',`<p>请在可信局域网核对目标服务的 SHA-256 指纹。有效至 ${date(s.expires)}。</p><code class="fingerprint">${esc(s.fingerprint)}</code>`):
 info('内网一段使用 HTTP','容器到目标的连接未加密。仅在可信局域网中使用。','warn')}
 <div class="submit-row">${s.kind==='web'?'<p>检查仅确认服务响应。请确保应用要求登录，并且只授予必要的访问权限。</p>':''}<label class="check confirm-check"><input type="checkbox" name="confirmed" required><span>${secure?'已核对指纹和服务登录保护':'已确认明文风险和服务登录保护'}，允许通过此域名公开访问，并同意申请公开证书。</span></label>
 ${primary('确认并启用','btn-lg')}</div></form>`)
}

function config(){
 const c=state.certificate
 return stack(card('同步域名',`<form data-form="configure" data-draft>
 ${field('完整域名','domain','text',`required maxlength="253" placeholder="sync.example.test" value="${esc(c.domain)}"`,'保留绿联 DDNS 对 AAAA 的更新，此处不含端口和协议。')}
 ${field('阿里云解析区','zone','text',`required maxlength="253" placeholder="example.test" value="${esc(c.zone)}"`)}
 <div class="divider"></div><h3>专用 RAM 凭据</h3><p>签发需要添加和删除此解析区的记录，自动转发还需查询记录。${c.configured?'保留现有凭据时，两项均留空。':''}</p>
 ${field('AccessKey ID','access','password',`autocomplete="off" maxlength="128" ${c.configured?'placeholder="已加密保存"':'required'}`)}
 ${field('AccessKey Secret','secret','password',`autocomplete="new-password" maxlength="128" ${c.configured?'placeholder="已加密保存"':'required'}`)}
 ${field('DNS 传播等待时间（秒）','wait','number',`min="30" max="1800" required value="${c.wait||180}"`,'建议 180 秒。验证超时可增至 600 秒。')}
 <label class="check"><input type="checkbox" required name="accepted" ${c.accepted?'checked':''}><span>我同意 <a href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer noopener">Let's Encrypt 服务协议</a>，授权自动签发和续签，并知悉域名将公开到证书透明度日志。</span></label>
 ${primary('保存并检查证书','btn-lg')}</form>`)+help('阿里云授权范围','<p>请使用限定在本解析区的 RAM 用户。证书使用 AddDomainRecord 和 DeleteDomainRecord，自动核对 CNAME 使用 DescribeDomainRecords。绿联 DDNS 继续管理同步域名的 AAAA 记录。</p>'))
}
function certList(){
 const c=state.certificate
 return [{cert:c,main:true,enabled:true,action:'cert-main'},...serviceList().map((r,i)=>({cert:r.certificate,enabled:r.spec.enabled,cleanup:r.cleanup,action:'service-cert:'+i}))]
}
function certState(item){
 const c=item.cert
 if(!item.enabled)return item.cleanup?badge('待清理','warn'):badge('暂停续签')
 return c.busy?badge('检查中','blue'):c.failed?badge('需要检查','warn'):certified(c)?badge('自动续签','good'):badge('等待签发')
}
function cert(){
 const c=state.certificate
 if(!c.configured)return stack(card('同步域名',empty('尚未配置域名','配置后可自动申请和续签 HTTPS 证书。','cert',button('配置域名与证书','config','plus','primary btn-md'))))
 const domains=certList()
 return card(caption('域名列表',domains.length+' 个'),domains.map(item=>{
  const c=item.cert
  return line('cert',c.domain,(item.main?'同步 · ':'')+(c.ready?'有效至 '+date(c.expires):c.stage),item.action,certState(item))
 }).join(''),button('修改配置','config','edit','ghost btn-md'))+
 help('证书如何更新？','<p>每个启用的域名单独申请证书。后台定期检查剩余有效期，在续签窗口内自动更新。某个域名续签失败时，已有效的证书继续使用。</p>')
}
function certDetail(){
 const item=certList().find(x=>x.cert.domain===current.arg)
 if(!item)return missing('cert')
 const c=item.cert, events=state.events.filter(e=>e.domain===c.domain)
 const actions=(!c.busy&&(item.enabled||item.cleanup)?button(item.cleanup?'重试清理':'立即检查',item.main?'renew':'service-renew','refresh','ghost btn-md'):'')+(item.main?button('修改配置','config','edit','subtle btn-md'):'')
 return stack(`<div id="cert-status">${card(esc(c.domain),
 dl([['证书状态',esc(!item.enabled&&!item.cleanup?'转发已停用':c.stage)],['当前生效',c.ready?esc(c.serving):'暂无'],['有效期至',date(c.expires)],['下次检查',!item.enabled&&!item.cleanup?'已暂停':c.next&&!c.busy?fmt(c.next):'等待安排']])+
 ((c.failed||c.busy||item.cleanup)&&c.hint?`<p class="${c.failed?'error':''}">${esc(c.hint)}</p>`:'')+`<div class="row">${actions}</div>`,certState(item))}</div>`+
 card('签发记录',eventList(events.slice(0,5)),button('全部日志','filter-cert','','subtle btn-sm')))
}
function domainPicker(){
 const hosts=[...new Set([...certList().map(x=>x.cert.domain),...state.events.map(e=>e.domain),logDomain].filter(Boolean))]
 return `<div class="picker-field"><label class="sr" for="domain-filter">筛选域名</label><select id="domain-filter"><option value="all">全部域名</option>${hosts.map(h=>`<option value="${esc(h)}" ${logDomain===h?'selected':''}>${esc(h)}</option>`).join('')}</select></div>`
}
async function serviceAction(type,i){
 const r=serviceList()[Number(i)]
 switch(type){
 case 'service-copy':return copyText(serviceURL(r))
 case 'service-cert':return go('certDetail',r.spec.domain)
 case 'service-edit':
 case 'service-on':return go('editService',r.spec.domain,false,{kind:r.spec.kind,editing:true})
 case 'service-remove':
 case 'service-off':{
  const remove=type==='service-remove'
  const label=remove?'移除':'停用'
  confirmAction('serviceAction',label+'服务',esc(r.spec.name)+' · '+esc(r.public)+'<br>'+
   (remove?'将移除转发配置。已有 CNAME 解析保留，如不再使用可去阿里云删除。':'当前连接会中断，其他服务和叠应同步继续运行。'),
   '确认'+label,`<input type="hidden" name="operation" value="${remove?'remove':'disable'}"><input type="hidden" name="domain" value="${esc(r.spec.domain)}"><input type="hidden" name="revision" value="${esc(state.services.revision)}">`)
  return
 }
 case 'service-renew':
  await api('services',{operation:'renew',domain:current.arg,revision:state.services.revision})
  await refresh(true);notify('已安排检查');return
 }
}
function serviceRequest(b,revision){
 const hasDAV=current.kind==='webdav'
 return {operation:'inspect',name:b.name,subdomain:b.subdomain,kind:current.kind,editing:current.editing?current.arg:'',ip:b.ip,port:Number(b.port),scheme:hasDAV?'https':b.scheme,manualDNS:b.manualDNS==='manual',websocket:!hasDAV&&!!b.websocket,revision}
}
function cancelServiceReview({fields,risk}){
 // Best effort on dismissal. Tickets also expire server-side, are single
 // use, and never become part of the navigation draft or browser storage.
 api('services',{operation:'cancelRisk',revision:fields.revision,riskTicket:risk.ticket}).catch(()=>{})
}
function reviewServiceRisk(source,fields,risk){
 dialog('核对敏感端口',`<form data-form="serviceRisk" class="service-form">
 ${servicePath(risk.public,risk.target)}
 <p>${esc(risk.warning)}</p>
 <label class="check confirm-check"><input type="checkbox" name="riskConfirmed" required autocomplete="off"><span>我已核对目标的身份验证和访问控制，了解公开风险，允许检查这个目标。</span></label>
 <small>仅本次有效，5 分钟内完成。检查后仍需确认启用。</small>
 ${primary('确认并检查','btn-md')}</form>`,{mode:'verify',size:'m'})
 modal.querySelector('form').review={source,fields,risk}
 modalTrigger=source.querySelector('[type=submit]')
}
async function serviceSubmit(cmd,b,form){
 const rev=current.rev??state.services.revision
 if(cmd==='service'||cmd==='serviceRisk'){
  const from=current
  const review=form.review,source=review?.source||form
  const fields=serviceRequest(Object.fromEntries(new FormData(source)),rev)
  const unchanged=()=>source.isConnected&&from===current&&JSON.stringify(fields)===JSON.stringify(serviceRequest(Object.fromEntries(new FormData(source)),rev))
  let request=fields
  if(cmd==='serviceRisk'){
   if(!b.riskConfirmed||!review||!source.isConnected||JSON.stringify(fields)!==JSON.stringify(review.fields)){
    closeModal(true);notify('内容已变更，请重新检查。',true);return
   }
   request={...fields,riskTicket:review.risk.ticket,riskConfirmed:true}
   delete form.review
  }
  let preview
  try{preview=await api('services',request)}
  catch(err){
   if(!review)throw err
   closeModal(true)
   if(!unchanged())return
   if(err.field==='port')return showServicePortError(source,err.message,true)
   const out=source.querySelector('.submit-row .error')
   out.hidden=false;out.textContent=err.message;out.scrollIntoView({block:'nearest'});return
  }
  if(review)closeModal()
  if(!unchanged()){
   if(preview.risk&&csrf)cancelServiceReview({fields,risk:preview.risk})
   return
  }
  if(preview.risk)return reviewServiceRisk(source,fields,preview.risk)
  go('confirmService','',false,{preview,rev})
  return
 }
 const isApply=cmd==='apply'
 const req=isApply?{operation:'apply',revision:current.rev,ticket:current.preview.ticket,confirmed:!!b.confirmed,plainConfirmed:!!b.confirmed}:{...b,confirmed:true}
 await api('services',req)
 closeModal()
 await refresh(true,true)
 if(isApply||b.operation==='remove')go('services','',true)
 else paint()
 notify(isApply?'转发已保存，证书生效后可用':b.operation==='remove'?'服务已移除，原解析已保留':'已停用该服务')
}

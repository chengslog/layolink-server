'use strict'
// Loaded before app.js. Opening this screen only reads the local snapshot.
// No SSH operation runs automatically on refresh, login or navigation.
const portErrors={
 port_invalid:'每次只能放行一个 TCP 或 UDP 端口。请输入 1024 至 65535 之间的非保留端口。',
 port_name:'请填写 1 至 40 个字符的服务名称。',port_pin:'请粘贴完整的 SSH 主机指纹，保留 SHA256: 前缀。',
 port_offline:'无法连接 AX9000。请检查路由器地址、局域网和 SSH 服务。',
 port_algorithms:'路由器与后台没有共同的 SSH 协商算法。请检查设备和固件版本，保留主机指纹校验。',
 port_timeout:'已连接路由器，但 SSH 握手超时。请检查局域网和路由器负载。',
 port_interrupted:'SSH 握手期间连接中断。请在服务信息中确认服务端已更新，并检查路由器的 SSH 服务。',
 port_handshake:'SSH 握手失败。请检查路由器 SSH 服务和固件兼容性。',
 port_key_changed:'路由器的 SSH 指纹不匹配。已停止连接，未发送 SSH 密码。请从可信设备核对主机身份。',
 port_password:'SSH 验证未通过。请核对路由器 root 的 SSH 密码。',
 port_slow:'SSH 验证连续失败，请等待 5 分钟再试。',port_session:'路由器未允许打开 SSH 会话，请检查 SSH 访问权限。',
 port_profile:'路由器配置与此功能不匹配。请核对 IPv6 总防火墙、原有同步规则和 AX9000 固件。',
 port_lease:'未核对到这台 NAS 的 IPv6 地址保留或当前租约，请检查 LAN1 的 DHCPv6 绑定。',
 port_busy:'有操作正在进行，或路由器有待保存的配置。请稍后重新核对。',
 port_conflict:'路由器已有冲突规则或状态已改变。请重新核对，其他规则不会被接管。',
 port_drift:'路由器上的规则与预期不符。请检查规则是否被其他工具修改，暂勿重复放行。',
 port_duplicate:'此协议和端口已有记录。请在服务列表中操作。',port_limit:'最多管理 32 个端口，请移除不用的已关闭记录。',
 port_first:'请先验证路由器。',port_stale:'端口列表已变更，请关闭弹窗并重新核对。',
 port_pending:'上次操作结果待核对。请先读取路由器状态。',port_apply:'路由器未通过变更校验，已尝试恢复原状。请重新核对。',
 port_rollback:'无法确认已恢复原状。请立即检查路由器防火墙和对应服务，切勿重复放行。',
 port_unknown:'未收到完整的路由器回执。请先重新核对端口状态。'
}
function portHeader(){
 const p=state.ports
 if(!p.gateway||p.broken||!p.book.fingerprint||p.book.pending)return ''
 return button('添加端口','port-add','plus','primary btn-md')
}
function portRow(rule,i,pending){
 const open=rule.state==='open', partial=rule.state==='partial'
 const status=pending?badge('待核对','warn'):partial?badge('未完全生效','warn'):open?badge('已放行','good'):badge('已关闭')
 const name=esc(rule.name), label=rule.protocol.toUpperCase()+' '+rule.port
 const toggle=pending?'':partial?button('撤销残留','port-close:'+i,'','danger btn-sm'):
   `<button class="port-toggle" type="button" role="switch" aria-checked="${open}" aria-label="${open?'关闭':'放行'} ${name} ${label}" data-do="port-${open?'close':'open'}:${i}"><span></span></button>`
 return `<li class="port-row">
 <div class="port-id"><span class="tile">${icon('ports')}</span><div><b>${name}</b><small>${label}</small></div></div>
 <div class="port-tools">${status}${toggle}${!pending&&!open&&!partial?button('<span class="sr">移除 '+name+'</span>','port-forget:'+i,'trash','icon btn-sm'):'<span class="port-space"></span>'}</div>
 </li>`
}
function portView(){
 const {gateway,nas,broken,book}=state.ports
 if(!gateway||broken)return info('防火墙管理暂不可用',broken?'请核对原项目的私有配置卷。':'当前支持使用局域网 IPv4 地址、网关末段为 1 的 AX9000。','warn')
 const rules=book.rules||[],bound=!!book.fingerprint
 const verify=button(bound?'重新核对':'验证路由器','port-inspect',bound?'refresh':'security',(bound&&!book.pending?'ghost':'primary')+' btn-md')
 const connection=block(`<div class="line static router-head">${tile('router')}<div class="grow"><b>小米 AX9000</b>
 <small>${book.checked?'上次核对 '+shortTime(book.checked):esc(gateway)+' · 尚未验证'}</small></div>${verify}</div>`)
 const warning=book.pending?info('上次变更待核对','请重新读取路由器状态。核对前暂停所有开关。','warn'):rules.some(r=>r.state==='partial')?info('存在未完成的规则','请先撤销残留，再决定是否重新放行。','warn'):''
 const shared=`<div class="line static">${tile('security','neutral')}<span class="grow"><b>共享 HTTPS 入口</b><small class="mono">TCP ${esc(state.port)}</small></span>${badge('受保护','readonly')}</div>`
 const list=rules.length?`<ul class="port-list">${rules.map((r,i)=>portRow(r,i,book.pending)).join('')}</ul>`:bound?empty('暂无独立端口规则','共享 HTTPS 端口已承载常规服务。如需放行独立 TCP 或 UDP 端口，请点击右上角「添加端口」。','ports'):''
 const count=bound?'独立放行 '+rules.filter(r=>r.state==='open').length+' 个':''
 return connection+warning+card(caption('IPv6 入站规则',count),shared+list,portHeader())+
 help('放行范围与 SSH 验证',dl([['目标 NAS',esc(nas)],['路由器',esc(gateway)],['入站方向','公网 IPv6 → LAN1']])+
 '<p>列表只记录叠应管理的额外端口。重新核对和开关操作才会连接路由器。共享端口上的域名无需单独放行。</p>'+(bound?'<code>'+esc(book.fingerprint)+'</code>':''))
}
function portDialog(type,index){
 const {book,gateway}=state.ports, initial=!book.fingerprint, rule=index==null?null:book.rules[Number(index)]
 const op=type==='port-add'?'open':type.slice(5)
 const verify=op==='inspect', forget=op==='forget', open=op==='open'
 const title=verify?(initial?'验证路由器':'重新核对端口'):forget?'移除本地记录':open?'放行服务端口':'关闭服务端口'
 const submit=verify?(initial?'验证并读取':'读取端口状态'):forget?'确认移除':open?'确认放行':'确认关闭'
 const hidden=(k,v)=>`<input type="hidden" name="${k}" value="${esc(v)}">`
 let fields=hidden('operation',op)+hidden('revision',book.revision)
 if(verify){
  fields+=`<p>连接 ${esc(gateway)}，只读核对这台 NAS 的 IPv6 防火墙规则。${initial?'请先核对后台 HTTPS 证书与容器日志中的指纹。':''}</p>`
  if(initial)fields+=field('SSH 主机指纹','fingerprint','text','required autocomplete="off" spellcheck="false" maxlength="58" placeholder="SHA256:…"','请使用之前可信连接保存的主机指纹。')+
   `<div class="port-command"><small>在之前连过路由器的电脑上运行</small><code>ssh-keygen -F ${esc(gateway)} -l -E sha256</code></div>`
 }else if(rule){
  fields+=hidden('protocol',rule.protocol)+hidden('port',rule.port)+hidden('name',rule.name)+
   `<div class="port-preview"><b>${esc(rule.name)}</b><span>${rule.protocol.toUpperCase()} ${rule.port}</span></div>`
 }else{
  fields+=field('服务名称','name','text','required maxlength="40" autocomplete="off" placeholder="例如，家庭影音"')+
   `<div class="port-fields"><div class="picker-field"><label for="firewall-protocol">协议</label><select id="firewall-protocol" name="protocol"><option value="tcp">TCP</option><option value="udp">UDP</option></select></div>
   ${field('NAS 服务端口','port','number','min="1024" max="65535" required step="1" inputmode="numeric" placeholder="1024 – 65535"')}</div><small class="reserved">系统端口、同步端口和常见管理端口受保护。</small>`
 }
 if(!verify){
  const desc=forget?'只移除已关闭的本地记录，此操作不会连接路由器。':open?'允许公网 IPv6 访问这台 NAS 的指定端口。我已核对服务的登录验证和加密设置。':'撤销此规则，新的公网连接将失去这条放行路径。现有连接可能暂时保持。'
  fields+=`<label class="check"><input type="checkbox" required name="confirmed"><span>${esc(desc)}</span></label>`
 }
 if(!forget)fields+=field('路由器 SSH 密码','sshPassword','password','autocomplete="off" required maxlength="256" data-1p-ignore data-lpignore="true"','仅本次连接 root@'+esc(gateway)+' 使用，后台不保存。')
 const opts=verify?{mode:'center',size:'m'}:(forget||op==='close')?{mode:'danger',size:'s'}:{mode:'verify',size:'m'}
 dialog(title,`<form data-form="ports" autocomplete="off">${fields}${primary(submit,'btn-md')}</form>`,opts)
 if(open){
  const f=modal.querySelector('form'), controls=f.elements
  const confirmation=f.querySelector('.check span')
  const update=()=>{
   controls.confirmed.checked=false
   f.querySelector('.error').hidden=true
   const port=controls.port.value, proto=controls.protocol.value.toUpperCase()
   if(/^\d+$/.test(port)){
    confirmation.textContent='允许公网 IPv6 访问这台 NAS 的 '+proto+' '+port+' 端口。我已核对服务的登录验证和加密设置。'
   }else confirmation.textContent='请先填写端口，再确认公网 IPv6 访问权限。'
  }
  update()
  for(const key of ['name','protocol','port'])controls[key].addEventListener('input',update)
 }
}
function portPayload(b){
 if(b.operation!=='inspect'){
  if(!/^[1-9][0-9]{3,4}$/.test(b.port)||Number(b.port)<1024||Number(b.port)>65535||state.ports.reserved.includes(Number(b.port)))throw Object.assign(Error(portErrors.port_invalid),{field:'port'})
  b.port=Number(b.port)
  b.confirmed=!!b.confirmed
 }
}

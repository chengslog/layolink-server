'use strict'
const davErrors={
 dav_local_port:'绿联 WebDAV 内网端口受保护。请放行「WebDAV」中的公网端口。',
 dav_setup:'请先检查 Compose 的 WebDAV 端口和私有配置卷。',
 dav_stale:'转发设置已变更，请刷新后重新核对。',
 dav_certificate:'需要有效的同步域名证书。请先检查「域名与证书」。',
 dav_pin:'绿联证书已更换或不在有效期内。连接已拦截，请在内网重新核对指纹。',
 dav_offline:'无法通过 HTTPS 连接绿联 WebDAV。请检查服务、证书、内网端口和 NAS 防火墙。',
 dav_login:'绿联未返回 WebDAV 登录验证。请确认 HTTPS 端口并关闭匿名访问。'
}
function davView(){
 const d=state.webdav,p=state.ports,book=p.book
 if(d.issue==='unmapped')return card('为 WebDAV 预留独立端口',
  '<p>保留原项目、同步端口和两个数据卷。在绿联 Docker 项目的 Compose 中，将以下两段分别加到已有的配置项下，再重新部署。</p>'+
  '<div class="dav-snippet"><span>environment 下</span><code>WEBDAV_PORT: "18445"\nWEBDAV_NAS_PORT: "5006"</code><span>ports 下</span><code>- "[::]:18445:8445/tcp"</code></div>'+
  '<p>5006 是绿联 WebDAV 的默认 HTTPS 端口。修改过的话，请按「控制面板 → 文件服务 → WebDAV」中的实际值填写。</p>',badge('未配置'))+
  info('重新部署后回到这里','核对绿联证书后才能启用转发。路由器只需放行外网端口 18445，内网端口和管理端口请保持关闭。')
 if(d.issue)return info('WebDAV 转发已暂停',({storage:'私有卷中的转发配置无法读取，请检查 go_private。',listener:'无法监听容器的 8445 端口，请检查端口占用。',invalid:'请检查 ADMIN_IP 和 WebDAV 内外端口。请避开管理端口、同步端口与保留端口。'})[d.issue],'warn')
 const ruleIndex=(book.rules||[]).findIndex(x=>x.protocol==='tcp'&&x.port===Number(d.port))
 const rule=(book.rules||[])[ruleIndex],open=rule?.state==='open'
 const status=book.pending?'待核对':!book.fingerprint?'未验证路由器':!rule?'未添加规则':open?'已放行':rule.state==='partial'?'待核对':'已关闭'
 const address=d.public?'https://'+d.public+'/':'等待域名证书'
 const heading=d.enabled?(d.ready&&!d.problem?badge('转发已启用','good'):badge('需检查','warn')):badge('未启用')
 const routerAction=(!p.gateway||p.broken)?'':(!book.fingerprint||book.pending)?button(book.fingerprint?'重新核对':'验证路由器','port-inspect','security','ghost'):
  rule&&rule.state!=='closed'?button('关闭端口','port-close:'+ruleIndex,'','ghost'):
  (d.ready&&!d.problem)?button('放行 TCP '+esc(d.port),rule?'port-open:'+ruleIndex:'dav-port','ports','ghost'):''
 const actions=(d.public?button(d.enabled?'重新核对证书':'检查绿联服务','dav-inspect','cert',d.enabled?'ghost':'primary'):button('配置域名证书','cert','cert','primary'))+
  (d.enabled?button('停用转发','dav-disable','','text danger'):'')
 const left=card('HTTPS 转发',
  '<div class="dav-path"><div><small>公网 IPv6 · WebDAV 地址</small><strong>'+esc(address)+'</strong></div>'+icon('arrow',18)+
  '<div><small>绿联内网 IPv4 · HTTPS</small><strong>https://'+esc(d.target)+'/</strong></div></div>'+
  '<div class="actions dav-actions">'+actions+(d.ready?button('复制地址','dav-copy','copy','ghost'):'')+'</div>'+
  (d.enabled?'<details class="port-detail"><summary>已确认的绿联证书 · 有效至 '+esc(date(d.expires))+'</summary><code>'+esc(d.fingerprint)+'</code></details>':''),heading)
 const right=card('AX9000 防火墙',dl([['公网放行','TCP '+esc(d.port)],['上次核对',esc(fmt(book.checked))]])+
  '<p class="dav-tip">这里只显示上次核对的规则。启停转发不会改动路由器。</p><div class="actions dav-actions">'+routerAction+button('NAS 端口','ports','','text')+'</div>',badge(status,open&&!book.pending?'good':''))
 const alert=d.problem?info('连接异常',davErrors[d.problem],'warn'):d.enabled&&!d.ready?info('转发已暂停','域名、端口或证书已变化。请核对现有配置与证书有效期。','warn'):''
 return alert+'<div class="grid uneven dav-grid"><div class="stack">'+left+
 info('使用绿联的 WebDAV 账号','客户端填写上方公网地址并保留原文件夹路径。使用仅授权所需目录的独立绿联账号。叠应转发请求，不保存 WebDAV 密码。')+'</div><div class="stack">'+right+
 info('仅向外开放 TCP '+esc(d.port),'确认绿联启用 HTTPS 并要求登录，再核对证书、放行外网端口。管理端口和绿联内网端口请留在局域网。')+'</div></div>'
}
function davDialog(op,probe){
 const d=state.webdav
 const hidden=(name,val)=>'<input type="hidden" name="'+name+'" value="'+esc(val)+'">'
 let fields=hidden('operation',op)+hidden('revision',d.revision)+hidden('public',d.public)
 let title='检查绿联服务',label='开始检查'
 if(op==='inspect'){
  fields+='<p>将通过 HTTPS 访问 '+esc(d.target)+'，确认服务要求登录并读取证书指纹。检查时不发送账号或密码。</p>'
 }else if(op==='enable'){
  if(probe.public!==d.public||probe.target!==d.target)throw Error(davErrors.dav_stale)
  title='核对绿联证书';label='确认并启用'
  fields+=hidden('fingerprint',probe.fingerprint)+
   '<p>绿联已要求登录。请在可信局域网访问下方内网地址，查看网站证书的 SHA-256 指纹，逐位核对后再启用。</p>'+
   '<div class="port-command"><b>https://'+esc(probe.target)+'/</b><code>'+esc(probe.fingerprint)+'</code><small>有效至 '+esc(date(probe.expires))+'</small></div>'+
   '<label class="check"><input type="checkbox" required name="confirmed"><span>指纹一致，允许通过 https://'+esc(d.public)+'/ 转发到该服务。</span></label>'
 }else{
  title='停用 WebDAV 转发';label='确认停用'
  fields+='<p>正在传输的文件可能中断。叠应同步与绿联原有 WebDAV 服务保持可用。</p><label class="check"><input type="checkbox" required name="confirmed"><span>确认停用转发。我会在 NAS 端口中单独关闭不再需要的放行规则。</span></label>'
 }
 dialog(title,'<form data-form="webdav">'+fields+primary(label)+'</form>')
}
async function davAct(type){
 if(type==='dav-copy'){
  try{await navigator.clipboard.writeText('https://'+state.webdav.public+'/');notify('已复制 WebDAV 地址')}
  catch{notify('请手动复制公网地址',true)}
 }else if(type==='dav-port'){
  portDialog('port-add')
  const f=modal.querySelector('form').elements
  f.name.value='绿联 WebDAV'
  f.port.value=state.webdav.port
  f.port.dispatchEvent(new Event('input'))
 }else davDialog(type.slice(4))
}

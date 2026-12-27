'use strict'
const davErrors={
 dav_local_port:'绿联 WebDAV 内网端口受保护。请通过「服务转发」添加 WebDAV。',
 dav_setup:'请先检查 Compose 的 WebDAV 端口和私有配置卷。',
 dav_stale:'转发设置已变更，请刷新后重新核对。',
 dav_certificate:'需要有效的同步域名证书。请先检查「域名与证书」。',
 dav_pin:'绿联证书已更换或不在有效期内。连接已拦截，请在内网重新核对指纹。',
 dav_offline:'无法通过 HTTPS 连接绿联 WebDAV。请检查服务、证书、内网端口和 NAS 防火墙。',
 dav_login:'绿联未返回 WebDAV 登录验证。请确认 HTTPS 端口并关闭匿名访问。'
}
function legacy(){
 const w=state.webdav
 if(!useLegacy())return missing('services')
 const warning=w.issue?davErrors.dav_setup:w.problem?davErrors[w.problem]:w.enabled&&!w.ready?'旧入口与当前证书不匹配。':''
 const actions=w.issue?'':(w.enabled?button('停用旧入口','dav-disable','','danger btn-md'):button('检查并启用旧入口','dav-inspect','','ghost btn-md'))+(w.public?button('复制旧地址','dav-copy','copy','ghost btn-md'):'')
 return stack(card('绿联 WebDAV',dl([['旧公网地址',esc(w.public||'等待证书')],['内网目标',esc(w.target||'待检查')],['当前状态',w.ready?'已启用':'未启用']])+(warning?info('请检查',esc(warning),'warn'):'')+
 `<div class="row">${actions}</div>`,tag('独立端口'))+
 (w.fingerprint?help('内网证书指纹','<code>'+esc(w.fingerprint)+'</code>'):'')+
 card('迁移到共享端口',`<p>保留此入口，先添加新域名。用手机流量验证并更新所有客户端后，再停用旧地址、关闭旧防火墙规则并移除独立端口映射。</p>
 <div class="row">${serviceList().some(r=>r.spec.kind==='webdav')?button('查看新服务','services','services','ghost btn-md'):button('添加 WebDAV 转发','choose:webdav','plus','primary btn-md')}</div>`)+
 block(line('router','管理独立端口','','ports')))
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
   '<div class="verify-box"><p class="mono">https://'+esc(probe.target)+'/</p><code>'+esc(probe.fingerprint)+'</code><small>有效至 '+esc(date(probe.expires))+'</small></div>'+
   '<label class="check confirm-check"><input type="checkbox" required name="confirmed"><span>指纹一致，允许通过 https://'+esc(d.public)+'/ 转发到该服务。</span></label>'
 }else{
  title='停用 WebDAV 转发';label='确认停用'
  fields+='<p>正在传输的文件可能中断。叠应同步与绿联原有 WebDAV 服务保持可用。</p><label class="check confirm-check"><input type="checkbox" required name="confirmed"><span>确认停用转发。我会在防火墙中单独关闭不再需要的放行规则。</span></label>'
 }
 const opts=op==='enable'?{mode:'verify',size:'m'}:op==='disable'?{mode:'danger',size:'s'}:{mode:'center',size:'s'}
 dialog(title,'<form data-form="webdav">'+fields+primary(label,'btn-md')+'</form>',opts)
}
async function davAct(type){
 if(type==='dav-copy'){
  try{await navigator.clipboard.writeText('https://'+state.webdav.public+'/');notify('已复制 WebDAV 地址')}
  catch{notify('请手动复制公网地址',true)}
 }else davDialog(type.slice(4))
}

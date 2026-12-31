"""Offline visual matrix for the console, served by TestBrowserHost.
Use SCREENSHOTS for a review directory. All example records are synthetic.
The independent browser.py suite drives the real console and form submissions.
"""
import json
import os
from browser import run
from playwright.sync_api import expect
from fixture_tls import lan_origin

WIDTHS = (1366, 390, 320)
INIT = r"""() => {
 const t='2026-12-27T05:10:00Z',expires='2027-03-20T05:10:00Z'
 const cert=domain=>({domain,serving:domain,configured:true,zone:'example.test',ready:true,accepted:true,
   wait:180,stage:'证书已加载',expires,next:'2027-02-01T05:10:00Z'})
 const rule=(id,name,enabled=true)=>({ready:enabled,public:id+'.example.test:18443',certificate:cert(id+'.example.test'),
   spec:{kind:id==='files'?'webdav':'web',scheme:'https',port:id==='files'?5006:8080,checked:t,ip:'192.0.2.20',
   enabled,name,domain:id+'.example.test',expires,fingerprint:'A1'.repeat(32)}})
 const device=(id,role,presence)=>({id,role,presence,n:128,last:t})
 const source=(ID,Repo,Auto)=>({ID,Repo,Auto,Enabled:true,Workflow:'123',RepoID:'42',ActorID:'27',
   Artifact:'Demo-*',Branch:'demo',Candidate:{},Checked:t,Success:t})
 const version=(n,repo,run)=>({version:'1.2.'+(n-40),buildVersion:String(n),date:'2026-12-2'+(n-40)+'T03:18:00Z',
    size:9860000,sha256:'0'.repeat(64),localizedDescription:'改进离线同步和数据恢复。',origin:repo?repo+' · #'+run+' · '+'a'.repeat(40):''})
 const one=source('p','example/layolink-ios-public',true),two=source('s','example/layolink-ios',false)
 Object.assign(one,{Result:'已自动发布 1.2.5 (45)',Latest:{Run:'115',Stage:'processed',Version:'1.2.5',Build:'45'}})
 Object.assign(two,{Result:'等待管理员确认此构建',Candidate:{Run:'116',Key:'sample',Name:'LayoLink-1.2.6-46-unsigned',SHA:'b'.repeat(40),Digest:'sha256:'+'c'.repeat(64)}})
 window.fixture={certificate:cert('sync.example.test'),port:'18443',rev:128,confirmed:127,origins:0,started:t,last:t,
  remote:{domain:'',enabled:false,ready:false,events:[],sessions:[],devices:[]},
  devices:[device('工作电脑','writer','online'),device('随身手机','editor','offline'),device('家庭平板','reader','unseen')],
  events:[{stage:'证书已加载',domain:'sync.example.test',at:t,msg:'已更新 HTTPS 证书。'},{stage:'同步完成',at:t,msg:'已保存最新数据。'}],
  storage:{database:'/data/sync.db',privateDir:'/private',databaseBytes:2490000},
  webdav:{public:'sync.example.test:18445',target:'192.0.2.20:5006',port:18445,enabled:true,ready:true,revision:1},
  services:{rules:[rule('files','家庭文件'),rule('photos','家庭相册',false)],nas:'192.0.2.20',revision:1},
  ports:{nas:'192.0.2.20',gateway:'192.0.2.1',reserved:[18443,18444],book:{revision:1,fingerprint:'DEMO',checked:t,
   rules:[{state:'open',name:'家庭媒体',port:8096,protocol:'tcp'},{state:'closed',name:'照片备份',port:9393,protocol:'tcp'}]}},
  schedule:{enabled:true,mounted:true,at:'03:00',last:t,next:'2026-12-28T03:00:00Z',keep:7,bytes:1499000,file:'demo-backup.db.age',revision:1},
  previous:true,apps:{packageReady:true,publishing:true,versions:[version(45,one.Repo,115),version(44),version(43,two.Repo,112)],feeds:{sources:[one,two]}}}
 window.renderCase=async (key,variant)=>{
  closeModal()
  clearTimeout(toastTimer)
  toast.hidden=true
  if(['claim','login','reset'].includes(key)){auth(key);return}
  state=structuredClone(window.fixture)
  filter='all';logDomain='';statusStale=false
  page=key;current=frame(key);trail=[]
  const first=state.services.rules[0], c=state.certificate, a=state.apps, [pub,priv]=a.feeds.sources
  const pending={device:'工作电脑',rev:128,request:'fixture',frozen:variant==='abandon'}
  if(key==='handoff')state.pending=pending
  if(key==='device')current.device='工作电脑'
  if(key==='route')current.arg=state.services.rules[variant==='disabled'||variant==='service-remove:1'?1:0].spec.domain
  if(key==='editService')Object.assign(current,{kind:'webdav',arg:first.spec.domain,editing:variant==='edit'})
  if(key==='editService'&&variant==='web')Object.assign(current,{kind:'web',arg:'',editing:false})
  if(key==='remote'&&['ready','busy','error','pending'].includes(variant)){
   const d='console.example.test',ready=['ready','pending'].includes(variant)
   state.remote={domain:d,public:d+':18443',enabled:true,ready,devices:ready?[{name:'测试电脑',created:t}]:[],
    certificate:{...cert(d),busy:variant==='busy',failed:variant==='error',ready},sessions:ready?[{device:'测试电脑',started:t,browser:'Chrome',ip:'192.0.2.20',expires}]:[],
    events:[{at:t,action:'enable',ip:'192.0.2.21',browser:'Safari'}]}
   if(variant==='pending')state.remote.pair={name:'测试手机',owner:true,submitted:true,ip:'192.0.2.22',browser:'Safari',expires}
  }
  if(key==='diagnostics'&&variant==='filter')filter='cert'
  if(key==='confirmService')current.preview={spec:first.spec,public:first.public,base:c.domain,dns:'add',status:200}
  if(key==='certDetail')current.arg=variant==='service'?first.spec.domain:c.domain
  if(variant==='empty'){
   if(key==='overview'||key==='devices')state.devices=[]
   if(key==='overview'){state.last='';state.certificate={}}
   if(key==='cert')state.certificate={}
   if(key==='services')state.services.rules=[]
   if(key==='diagnostics')state.events=[]
   if(key==='apps'){a.versions=[];a.feeds.sources=[];a.publishing=false}
   if(key==='backup')state.schedule={mounted:false,issue:'schedule_folder'}
   if(key==='ports')state.ports.book={}
  }
  if(variant==='busy'){
   if(key==='apps')pub.Checking=true
   if(key==='backup')state.schedule.running=true
   if(key==='certDetail')c.busy=true
   if(key==='ports')state.ports.book.pending=true
  }
  if(variant==='error'){
   if(key==='apps'){
    pub.Result='令牌失效、无读取权限或请求已限流';pub.Latest={}
    priv.Result='同一构建号内容不同，已暂停此版本，请核查后使用新构建号';priv.Candidate={}
   }
   if(key==='diagnostics'){state.pending=pending;state.events.unshift({stage:'同步冲突',msg:'请核对本次操作结果。',at:state.last})}
   if(key==='services')state.services.broken=true
   if(key==='certDetail')Object.assign(c,{failed:true,stage:'续签失败',hint:'请检查解析区配置和授权范围。'})
   if(key==='ports')state.ports.book.rules[0].state='partial'
   if(key==='backup')state.schedule.issue='schedule_cleanup'
   if(key==='route')first.problem='route_offline'
  }
  if(variant==='long'){
   if(key==='apps')pub.Repo='example/'+'mobile'.repeat(16)
   if(key==='device')current.device=state.devices[0].id='长名称设备'+'NAS'.repeat(18)
   if(key==='services')first.spec.name='家庭相册和共享文件'.repeat(4)
   if(key==='ports')state.ports.book.rules[0].name='家庭媒体服务'.repeat(6)
  }
  if(variant==='legacy-off')state.webdav.enabled=false
  if(variant==='manual'){a.versions.unshift({...a.versions[0],version:'1.2.6',buildVersion:'46',origin:''});pub.Latest={Run:'120',Stage:'unsigned',Version:'1.2.7',Build:'47'}}
  paint()
  if(key==='remote'&&variant==='preview')remotePreview(state.remote)
  if(variant==='opened')document.querySelectorAll('#view details').forEach(d=>d.open=true)
  if(variant==='disabled-submit'){const b=document.querySelector('#view [type=submit]');b.disabled=true;b.setAttribute('aria-busy','true')}
  if(variant==='form-error'){const el=document.querySelector('#view .error');el.textContent='请核对应用标识、版本及构建号。';el.hidden=false}
  if(variant==='dav-confirm')davDialog('enable',{public:state.webdav.public,target:state.webdav.target,expires,fingerprint:'1A'.repeat(32)})
  if(variant==='sample-qr')appSecret('https://demo.example.test/sample',Array.from({length:21},(_,x)=>Array.from({length:21},(_,y)=>(x+y)%3===0)))
  if(variant==='sample-token')appSecret('DEMO-ONLY')
  if(variant==='recovery')reveal('DEMO-ONLY',true)
  if(variant==='pair-token')reveal('DEMO-ONLY')
  if(variant==='app-publisher-new'){a.publishing=false;paint();appOperation('publisher')}
  if(variant==='dav-inspect'){state.webdav.enabled=false;paint()}
  if(variant==='backup-stop'||variant==='backup-download'||variant==='previous'||variant==='freeze'||variant==='abandon'||
   /^(?:app-(rotate|disable|publisher)$|feed-|revoke:|role:|port-|dav-(inspect|disable)|service-(off|remove):)/.test(variant))await act(variant)
  window.scrollTo(0,0)
 }
 return Object.keys(renderers)
}"""

VARIANTS = {
    'overview': 'empty', 'devices':'empty opened', 'device':'role:0 revoke:0 long',
    'pair':'pair-token', 'handoff':'freeze abandon', 'services':'empty error long opened',
    'route':'disabled error service-off:0 service-remove:1', 'editService':'edit web',
    'legacy':'legacy-off dav-inspect dav-confirm dav-disable', 'cert':'empty', 'certDetail':'busy error service',
    'ports':'empty busy error long port-inspect port-add port-open:1 port-close:0 port-forget:1',
    'apps':'empty error long manual busy opened form-error disabled-submit feed-add feed-edit:p feed-delete:p feed-approve:s feed-help app-rotate app-disable app-publisher app-publisher-new sample-qr sample-token',
    'diagnostics':'empty error filter', 'remote':'preview ready pending busy error', 'backup':'busy empty error backup-stop backup-download previous opened',
    'security':'recovery', 'about':'opened'
}

CHECK = """(scope) => {
 const issues=[], root=modal.open?modal:scope?document.querySelector(scope):document
 if(document.documentElement.scrollWidth>innerWidth+1||modal.open&&modal.scrollWidth>modal.clientWidth+1)issues.push('overflow')
 const visible=e=>(typeof e.checkVisibility==='function'?e.checkVisibility():true)&&e.getClientRects().length>0&&getComputedStyle(e).visibility!=='hidden'
 const touchBox=el=>{
  const r=el.getBoundingClientRect()
  const af=getComputedStyle(el,'::after')
  const has=af&&af.content&&af.content!=='none'&&af.content!=='normal'
  return {
   visW:r.width, visH:r.height,
   hitW:Math.max(r.width, has?(parseFloat(af.width)||0):0),
   hitH:Math.max(r.height, has?(parseFloat(af.height)||0):0),
  }
 }
 const expectedMobileH=el=>{
  if(el.closest('dialog .dialog-foot, .stack > .actions, .welcome')||el.classList.contains('btn-lg'))return 44
  if(el.matches('header button.control.icon, button.control.back'))return 34
  if(el.matches('.device-actions button.control.ghost, .repo-list > .top .repo-tools button.control.icon'))return 34
  if(el.closest('.repo-row > .repo-tools, .schedule-card .actions, .service-actions'))return 34
  if(el.matches('button.control.icon, .port-tools button.control.icon, .summary-head button.control'))return 32
  if(el.classList.contains('btn-sm'))return 28
  return 34
 }
 const isSquareMobileIcon=el=>el.matches('button.control.icon, button.control.back, .summary-head button.control, .device-actions button.control.ghost')
 const controls=[...root.querySelectorAll('button,summary,input[type=file]')].filter(visible)
 for(const el of controls){
  const r=el.getBoundingClientRect(), key=el.dataset.do||el.dataset.menuToggle||el.tagName
  const tb=touchBox(el)
  if(r.left< -1||r.right>innerWidth+1)issues.push('outside '+key)
  if(innerWidth<=760&&(tb.hitW<43.8||tb.hitH<43.8))issues.push('target('+Math.round(tb.hitW)+'x'+Math.round(tb.hitH)+') '+key)
  if(el.tagName==='BUTTON'&&!el.textContent.trim()&&!el.getAttribute('aria-label'))issues.push('name '+key)
  if(el.matches('button,summary')&&!(innerWidth<=760&&isSquareMobileIcon(el))&&el.scrollWidth>el.clientWidth+2)issues.push('clipped '+key)
  if(el.matches('button.control')){
   const st=getComputedStyle(el)
   if(parseFloat(st.borderTopWidth)<0.5||st.borderTopColor==='rgba(0, 0, 0, 0)')issues.push('borderless '+key)
   if(innerWidth>760&&![30,36,44].some(h=>Math.abs(r.height-h)<=1))issues.push('height('+Math.round(r.height)+') '+key)
   if(innerWidth<=760){
    const exp=expectedMobileH(el)
    if(Math.abs(tb.visH-exp)>1.0)issues.push('mobile-vis-h('+Math.round(tb.visH)+'!='+exp+') '+key)
    if(isSquareMobileIcon(el)&&Math.abs(tb.visW-exp)>1.0)issues.push('mobile-vis-w('+Math.round(tb.visW)+'!='+exp+') '+key)
    if(tb.visH<43&&r.top>=8&&r.bottom<=innerHeight-8&&r.left>=8&&r.right<=innerWidth-8){
     const cx=r.left+r.width/2
     const topHit=document.elementFromPoint(cx, r.top-3)
     const botHit=document.elementFromPoint(cx, r.bottom+3)
     if(topHit&&!el.contains(topHit)&&botHit&&!el.contains(botHit))issues.push('hit-clipped '+key)
    }
   }
  }
 }
 if(innerWidth<=760){
  for(const row of root.querySelectorAll('.service-row')){
   const badge=row.querySelector('.service-state .badge')
   const ico=row.querySelector('.service-tools button.control.icon')
   if(badge&&ico&&visible(badge)&&visible(ico)){
    const br=badge.getBoundingClientRect(), ir=ico.getBoundingClientRect()
    const delta=Math.abs((br.top+br.height/2)-(ir.top+ir.height/2))
    if(delta>2.0)issues.push('service-align('+delta.toFixed(1)+')')
   }
  }
 }
 for(const group of root.querySelectorAll('.actions,.repo-tools,.dialog-actions,.device-actions,.ios-links,.service-tools')){
  const btn=[...group.querySelectorAll(':scope > button')].filter(visible)
  const textBtn=btn.filter(e=>!e.classList.contains('icon'))
  if(textBtn.length>2)issues.push('too-many-buttons('+textBtn.length+')')
  if(btn.filter(e=>e.classList.contains('primary')).length>1)issues.push('duplicate emphasis')
  const all=[...group.querySelectorAll(':scope > button, :scope > .more-menu > .more-trigger')].filter(visible)
  for(const [i,a] of all.entries())for(const b of all.slice(i+1)){
   const x=a.getBoundingClientRect(),y=b.getBoundingClientRect()
   if(Math.min(x.bottom,y.bottom)-Math.max(x.top,y.top)>1&&Math.min(x.right,y.right)-Math.max(x.left,y.left)>1)issues.push('overlap')
  }
 }
 if(!modal.open&&page==='route'&&!document.querySelector('.service-detail > .service-actions:last-child'))issues.push('missing-service-actions')
 for(const foot of root.querySelectorAll('.service-detail > .service-actions')){
  const buttons=[...foot.querySelectorAll('button.control')].filter(visible)
  const mobile=innerWidth<=760, disabled=!!foot.querySelector('[data-do^="service-on:"]')
  const keys=buttons.map(b=>b.dataset.do?.split(':')[0]||'more').join(',')
  const order=disabled?(mobile?'service-edit,service-on,more':'service-remove,service-edit,service-on'):'service-off,service-edit'
  if(keys!==order)issues.push('service-order '+keys)
  const boxes=buttons.map(b=>b.getBoundingClientRect())
  if(!boxes.length||Math.abs(foot.getBoundingClientRect().right-boxes.at(-1).right)>.5)issues.push('service-right')
  boxes.forEach((b,i)=>{
   if(!mobile&&(b.width!==104||b.height!==36))issues.push('service-size')
   if(mobile&&i===1&&Math.abs(b.width-boxes[0].width)>.5)issues.push('service-width')
   if(i&&Math.abs(b.left-boxes[i-1].right-(!mobile&&i===1?12:8))>.5)issues.push('service-gap')
   if(b.top!==boxes[0].top)issues.push('service-wrap')
  })
 }
 if(modal.open&&modal.classList.contains('drawer'))issues.push('drawer-not-removed')
 return {issues,controls:controls.length,dialog:modal.open,title:modal.open?modal.getAttribute('aria-label'):document.querySelector('#title,.authform h2')?.textContent}
}"""

def check_appearance(page, width, shots):
    trigger = page.locator(".ds-theme-trigger")
    popup = page.locator("#appearance-options")
    layout = """() => [scrollY, ...['header','#title','.ds-theme-trigger','.content','#view'].flatMap(s=>{
        const {x,y,width,height}=document.querySelector(s).getBoundingClientRect()
        return [x,y,width,height]
    })]"""
    before = page.evaluate(layout)
    trigger.press("Enter")
    assert trigger.get_attribute("aria-expanded") == "true"
    assert page.evaluate(layout) == before
    assert trigger.evaluate("e=>document.activeElement===e")
    assert page.locator("[data-accent-choice]").count() == 8
    assert page.evaluate("""() => {
        const chosen=document.querySelector('.ds-choice-card[aria-pressed=true] .ds-choice-check')
        return getComputedStyle(chosen).display!=='none' &&
          [...document.querySelectorAll('.ds-choice-card[aria-pressed=false] .ds-choice-check')].every(c=>getComputedStyle(c).display==='none') &&
          !document.querySelector('aside .ds-choice-check,.tabbar .ds-choice-check,.ds-theme-modes .ds-choice-check')
    }"""), "only the selected accent carries a check"
    assert popup.evaluate("""el => {
        const b=document.querySelector('.ds-theme-trigger').getBoundingClientRect(), p=el.getBoundingClientRect()
        const [ox,oy]=getComputedStyle(el).transformOrigin.split(' ').map(parseFloat)
        const w=Math.min(320,document.documentElement.clientWidth-16)
        const grid=el.querySelector('.ds-theme-grid'), foot=el.querySelector('.ds-theme-popover-foot')
        return el.matches('.ds-theme-popover') && getComputedStyle(el).position==='fixed' &&
          getComputedStyle(el.closest('header')).position==='sticky' &&
          Math.abs(p.width-w)<1 && Math.abs(p.left-Math.max(8,b.right-w))<1 && Math.abs(p.top-b.bottom-6)<1 &&
          el.dataset.side==='below' && el.dataset.align==='right' && Math.abs(ox-w)<1 && oy===0 &&
          grid.children.length===8 && getComputedStyle(grid).gridTemplateColumns.split(' ').length===2 &&
          foot.textContent.trim() && foot.getBoundingClientRect().top>=grid.getBoundingClientRect().bottom &&
          p.bottom>document.querySelector('.content').getBoundingClientRect().top &&
          p.left>=8 && p.right<=innerWidth-8 && p.bottom<=innerHeight-8 && el.scrollWidth<=el.clientWidth &&
          getComputedStyle(el).animationName==='none' && el.contains(document.elementFromPoint(p.x+p.width/2,p.y+p.height/2))
    }"""), "anchored above the content, bounded by the viewport, with reduced motion"
    # The popup intentionally covers some controls in the page underneath.
    issues = page.evaluate(CHECK, "header")["issues"]
    assert not issues, issues
    if shots:
        page.screenshot(path=shots/f"{width}-theme.png", animations="disabled")
    page.keyboard.press("Escape")
    assert trigger.evaluate("e=>e.getAttribute('aria-expanded')==='false' && document.activeElement===e")
    assert page.evaluate(layout) == before
    trigger.click()
    page.locator("#title").click()
    assert popup.is_hidden() and page.evaluate("document.activeElement.id==='title'")
    trigger.press("Space")
    for button in popup.locator("[data-set-theme], [data-accent-choice]").all():
        page.keyboard.press("Tab")
        assert button.evaluate("e=>document.activeElement===e && e.matches(':focus-visible')")
    page.keyboard.press("Tab")
    assert page.evaluate("!document.activeElement.closest('header')")
    page.keyboard.press("Shift+Tab")
    assert popup.locator("[data-accent-choice]").last.evaluate("e=>document.activeElement===e")
    page.keyboard.press("Escape")
    size = page.viewport_size
    page.set_viewport_size({"width":width, "height":280})
    trigger.press("Enter")
    assert popup.evaluate("e=>e.scrollHeight>e.clientHeight && e.getBoundingClientRect().bottom<=innerHeight")
    page.locator("[data-accent-choice]").last.click()
    assert trigger.evaluate("e=>document.activeElement===e")
    page.set_viewport_size(size)
    for mode in ("light", "dark", "auto"):
        trigger.click()
        page.locator(f'[data-set-theme="{mode}"]').click()
        assert popup.is_visible()
        for i, accent in enumerate(("mono", "forest", "plum", "editorial", "cobalt", "nordic", "titanium", "crimson")):
            if i:
                trigger.click()
            page.locator(f'[data-accent-choice="{accent}"]').click()
            assert trigger.evaluate("e=>e.getAttribute('aria-expanded')==='false' && document.activeElement===e")
            assert page.evaluate("""([mode,accent])=>{
              const root=document.documentElement.dataset
              const stored=JSON.parse(localStorage.getItem('layods:appearance:layolink-server'))
              return root.theme===mode && root.accent===accent && root.themeSave==='saved' &&
                stored.theme===mode && stored.accent===accent &&
                Object.keys(stored).length===2 && sessionStorage.length===0 && localStorage.length===1
            }""", [mode, accent])
    page.evaluate("appearance.set('auto','mono')")
    page.emulate_media(color_scheme="dark")
    expect(page.locator("[data-theme-label]")).to_contain_text('深色')
    assert page.evaluate("document.documentElement.dataset.theme==='auto'")
    page.emulate_media(color_scheme="light")
    expect(page.locator("[data-theme-label]")).to_contain_text('浅色')


def check_selects(page, width, shots):
    for key, variant, field_id in (("pair", "", "device-role"), ("device", "role:0", "edit-role"),
                                   ("ports", "port-add", "firewall-protocol"), ("diagnostics", "", "log-filter"),
                                   ("diagnostics", "filter", "domain-filter"), ("editService", "web", "service-scheme"),
                                   ("editService", "web", "service-dns")):
        page.evaluate("([k,v])=>window.renderCase(k,v)", [key, variant])
        control = page.locator("#" + field_id + "-control")
        native = page.locator("#" + field_id)
        assert native.is_hidden() and control.get_attribute("role") == "combobox"
        assert page.locator(".ds-picker-list").count() == page.locator("select").count()
        first = native.input_value()
        control.press("Enter")
        popup = page.locator("#" + field_id + "-list")
        assert popup.is_visible()
        assert popup.evaluate("e=>{const r=e.getBoundingClientRect();return r.top>=0&&r.bottom<=innerHeight&&r.width>0&&r.height>35}")
        if page.locator("dialog").is_visible():
            assert popup.evaluate("e=>!!e.closest('dialog')")
        if shots and field_id in ("edit-role","firewall-protocol","log-filter","domain-filter"):
            page.screenshot(path=shots/f"{width}-picker-{field_id}.png", animations="disabled")
        control.press("End")
        control.press("Escape")
        assert control.evaluate("e=>document.activeElement===e && e.getAttribute('aria-expanded')==='false'")
        assert native.input_value() == first
        control.press("Space")
        control.press("End")
        control.press("Enter")
        assert native.input_value() != first and control.evaluate("e=>e===document.activeElement")
        control.press("ArrowUp")
        control.press("Tab")
        assert not popup.is_visible()
        if page.locator("dialog").is_visible():
            page.keyboard.press("Escape")
            assert not page.locator("dialog").is_visible()
    page.evaluate("window.renderCase('pair','')")
    page.locator("[type=submit]").click()
    assert page.evaluate("""()=>{
      const el=document.querySelector('[name=id]')
      return el.getAttribute('aria-invalid')==='true'&&document.activeElement===el&&
             !!document.getElementById(el.getAttribute('aria-describedby'))?.textContent
    }""")
    page.locator("[name=id]").fill("测试设备")
    assert page.locator(".field-error").count() == 0
    assert page.evaluate("""()=>{
      const el=document.getElementById('device-role')
      el.disabled=true;enhancePickers(app)
      return document.querySelector('#device-role-control').disabled && !new FormData(el.form).has('role')
    }""")


def fallback(browser, info):
    # Deliberately omit Select enhancement and deny preference writes.
    with browser.new_context(locale="zh-CN", has_touch=True, viewport={"width": 390,"height": 844}) as ctx:
        page = ctx.new_page()
        page.route("**/*", lan_origin(info).serve)
        page.route("**/controls.js", lambda route: route.abort())
        page.add_init_script("Storage.prototype.setItem=()=>{throw new DOMException('blocked','SecurityError')}")
        page.goto(info["url"])
        page.locator("form[data-form=claim]").wait_for()
        page.evaluate(INIT)
        page.evaluate("window.renderCase('pair','')")
        page.locator("#device-role").select_option("editor")
        assert page.evaluate("new FormData(document.querySelector('form')).get('role')==='editor'")
        page.locator(".ds-theme-trigger").tap()
        page.locator("[data-set-theme=dark]").tap()
        assert page.locator("html").get_attribute("data-theme") == "dark"
        assert page.locator("html").get_attribute("data-theme-save") == "unavailable"
        assert "仅本页生效" in page.locator("[data-theme-label]").inner_text()
        page.locator("[data-accent-choice=forest]").tap()
        assert page.locator("#appearance-options").is_visible()
        assert "仅本页生效" in page.locator("[data-theme-label]").inner_text()
        assert page.evaluate("!localStorage.length && !sessionStorage.length")
        page.reload()
        page.locator("form[data-form=claim]").wait_for()
        assert page.locator("html").get_attribute("data-theme") == "auto"
    print("PASS native select, blocked storage and touch")


def exercise(browser, info, directory, shots):
    context = browser.new_context(locale="zh-CN", timezone_id="Asia/Shanghai",
                                  service_workers="block", reduced_motion="reduce")
    page = context.new_page()
    page.set_default_timeout(4500)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    url = info["url"]
    page.route("**/*", lan_origin(info).serve)
    page.goto(url)
    page.locator("form[data-form=claim]").wait_for()
    routes = page.evaluate(INIT)
    results = []
    cases = [(k, "") for k in ["claim", "login", "reset"]+routes]
    cases += [(k, v) for k, variants in VARIANTS.items() for v in variants.split()]
    before = os.getenv("CONTROLS_BASELINE")
    for width, mode in [(w, m) for w in WIDTHS for m in ("light", "dark")]:
        page.emulate_media(color_scheme=mode)
        page.evaluate("() => {document.documentElement.dataset.theme='auto';appearance.sync()}")
        assert page.evaluate("appearance.mode()") == mode
        prefix = f"{width}-{mode}"
        page.set_viewport_size({"width": width, "height": 930 if width>760 else 844})
        for key, variant in cases:
            name = key + ("-"+variant.replace(":", "_") if variant else "")
            if before and name not in ('apps','apps-feed-delete_p','apps-opened','login','overview','services','ports','backup','certDetail','devices','restore','security','legacy','route-service-off_0','apps-feed-edit_p'):
                continue
            try:
                page.evaluate("([k,v])=>window.renderCase(k,v)", [key,variant])
                page.mouse.move(1, 1)
                result=page.evaluate(CHECK)
                result.update(width=width, mode=mode, name=name, route=key, variant=variant)
                results.append(result)
                if result['issues']:
                    print(prefix, name, result['issues'], flush=True)
                if shots:
                    # Full-page Chrome captures otherwise paint the fixed tab bar over content.
                    fit = width <= 760 and not result['dialog'] and page.locator('.tabbar').is_visible()
                    if fit:
                        page.set_viewport_size({"width":width, "height":page.evaluate("document.documentElement.scrollHeight")})
                    page.screenshot(path=shots/f"{prefix}-{name}.png", animations="disabled",
                                    full_page=not result["dialog"])
                    if fit:
                        page.set_viewport_size({"width":width, "height":844})
                    if name == "apps":
                        sections = {"release":".ios-release", "sources":".repo-list",
                                    "upload":"section:has(>form[data-form=app-upload])",
                                    "history":"#apps-history", "token":"section:has([data-do=app-publisher])"}
                        for label, selector in sections.items():
                            page.locator(selector).last.screenshot(path=shots/f"{prefix}-section-{label}.png")
                    if result["dialog"] and page.evaluate("(() => { const b = modal.querySelector('.dialog-body') || modal; return b.scrollHeight > b.clientHeight + 1 })()"):
                        page.evaluate("(() => { const b = modal.querySelector('.dialog-body') || modal; b.scrollTop = b.scrollHeight })()")
                        page.screenshot(path=shots/f"{prefix}-{name}-bottom.png", animations="disabled")
                if result["dialog"]:
                    page.keyboard.press("Escape")
                    assert not page.locator("dialog").is_visible()
            except Exception:
                print("Failed case",prefix,name)
                raise
        if not before and mode == "light":
            page.evaluate("window.renderCase('apps','')")
            refresh=page.locator('[data-do=refresh]')
            refresh.hover()
            color = "el=>getComputedStyle(el).backgroundColor"
            hover = refresh.evaluate(color)
            page.mouse.down()
            assert refresh.evaluate(color) != hover
            page.mouse.move(1, 1)
            page.mouse.up()
            assert page.locator('input[type=file]').evaluate(
                "el=>getComputedStyle(el).borderRadius !== '0px' && getComputedStyle(el,'::file-selector-button').cursor === 'pointer'")
            refresh.focus()
            page.keyboard.press("Tab")
            assert page.evaluate("document.activeElement.matches(':focus-visible')")
            help_button=page.locator('[data-do=feed-help]')
            help_button.focus()
            page.keyboard.press("Enter")
            page.locator("dialog").wait_for()
            # LayoDS: keyboard-opened dialog keeps visible heading focus outline + bidirectional Shift+Tab/Tab loop + Esc restore
            assert page.evaluate("""() => {
                const h2 = document.querySelector('dialog[open] h2')
                const st = getComputedStyle(h2)
                return document.activeElement === h2 && h2.matches(':focus-visible') && st.outlineStyle !== 'none' && parseFloat(st.outlineWidth) >= 2
            }"""), "Keyboard-opened dialog heading missing visible focus outline"
            page.keyboard.press("Shift+Tab")
            assert page.evaluate("""() => {
                const d = document.querySelector('dialog[open]')
                const list = [...d.querySelectorAll('button:not(:disabled), input:not(:disabled):not([type="hidden"]), select:not(:disabled), textarea:not(:disabled)')].filter(e => e.getClientRects().length > 0)
                return !!d.contains(document.activeElement) && document.activeElement === list[list.length - 1]
            }"""), "Shift+Tab from dialog heading escaped or missed last control"
            page.keyboard.press("Tab")
            assert page.evaluate("""() => {
                const d = document.querySelector('dialog[open]')
                const list = [...d.querySelectorAll('button:not(:disabled), input:not(:disabled):not([type="hidden"]), select:not(:disabled), textarea:not(:disabled)')].filter(e => e.getClientRects().length > 0)
                return !!d.contains(document.activeElement) && document.activeElement === list[0]
            }"""), "Forward Tab from last dialog control failed to wrap to first control"
            page.keyboard.press("Escape")
            assert help_button.evaluate("e=>document.activeElement===e")
            trigger=page.locator('[data-menu-toggle="feed-p"]')
            trigger.click()
            assert trigger.get_attribute("aria-expanded") == "true"
            assert page.locator('#menu-feed-p').is_visible()
            page.keyboard.press("Escape")
            assert trigger.get_attribute("aria-expanded") == "false"
            assert trigger.evaluate("e=>document.activeElement===e")
            # Ordinary edit dialog: pure title (0 risk dots) + Shift+Tab skips hidden/disabled fields cleanly
            trigger.click()
            page.locator('#menu-feed-p [data-do="feed-edit:p"]').click()
            assert page.locator('dialog .dialog-risk-dot').count() == 0, "Ordinary edit dialog must use pure title without warning icon"
            page.keyboard.press("Shift+Tab")
            assert page.evaluate("document.querySelector('dialog[open]')?.contains(document.activeElement) && document.activeElement.type === 'submit'"), "Shift+Tab in edit dialog missed submit button"
            page.keyboard.press("Escape")
            assert not page.locator("dialog").is_visible()
            # Danger delete dialog: risk dot present + destructive button + Shift+Tab loop
            trigger.click()
            page.locator('#menu-feed-p [data-do="feed-delete:p"]').click()
            assert page.locator('dialog .dialog-risk-dot').count() == 1
            assert page.locator('dialog .destructive').count()==1
            page.keyboard.press("Shift+Tab")
            assert page.evaluate("document.querySelector('dialog[open]')?.contains(document.activeElement) && document.activeElement.classList.contains('destructive')"), "Shift+Tab in danger dialog missed last button"
            page.locator('dialog [data-do=dismiss]').click()
            assert not page.locator("dialog").is_visible()
            if width > 760:
                page.evaluate("window.renderCase('apps','')")
                assert page.evaluate("""() => {
                    const inp = document.querySelector('form[data-form="app-upload"] textarea, form[data-form="app-upload"] input[type="file"]')
                    const sec = document.querySelector('.repo-tools button.control:not(.primary):not(.subtle)')
                    return getComputedStyle(inp).borderTopColor !== getComputedStyle(sec).borderTopColor
                }"""), "Input border must use independent --ds-border-input distinct from light secondary button border"
            check_appearance(page, width, shots)
            check_selects(page, width, shots)
            page.evaluate("window.renderCase('apps','')")
            summary=page.locator("details summary").first
            summary.focus()
            page.keyboard.press("Space")
            assert summary.evaluate("e=>e.parentNode.open")
            page.evaluate("window.renderCase('apps','busy')")
            assert page.locator('[data-do="feed-check:p"][aria-busy=true]').is_disabled()
            page.evaluate("window.renderCase('services','')")
            assert page.locator('.service-toggle').first.is_visible() == (width > 760)
            page.evaluate("window.renderCase('ports','')")
            switch=page.locator('[role=switch]').first
            switch.focus()
            page.keyboard.press("Space")
            page.locator('dialog').wait_for()
            page.keyboard.press("Escape")
    if shots:
        (shots/"results.json").write_text(json.dumps(results,ensure_ascii=False,indent=2),encoding="utf-8")
    print("Cases",len(results),"routes",len(routes),"issues",sum(bool(x['issues']) for x in results),"errors",errors)
    assert not errors
    assert before or all(not x['issues'] for x in results)
    context.close()
    if not before:
        fallback(browser, info)


if __name__ == "__main__":
    run(exercise)

import https from 'node:https'
import tls from 'node:tls'
import {readFileSync} from 'node:fs'
import {X509Certificate} from 'node:crypto'
import {once} from 'node:events'
import {join} from 'node:path'

const domain=process.env.TLS_DOMAIN
const port=Number(process.env.PORT??8443)
const policy={minVersion:'TLSv1.2'}

// Test the exact credentials against Node's trust store before replacing the context.
async function verify(credentials){
  const probe=tls.createServer(credentials,s=>s.end())
  try{
    probe.listen(0,'127.0.0.1')
    await once(probe,'listening')
    const socket=tls.connect({host:'127.0.0.1',port:probe.address().port,servername:domain,rejectUnauthorized:true})
    socket.setTimeout(5000,()=>socket.destroy(Error()))
    try{await once(socket,'secureConnect')}finally{socket.destroy()}
  }finally{probe.close()}
}

export async function serve(options,handler){
  if(!domain) throw Error()
  let active,previous,expires,failed=false
  async function load(file){
    const raw=readFileSync(join(process.env.TLS_DIR||'/tls',file),'utf8')
    if(raw!==previous){
      const {cert,key}=JSON.parse(raw)
      const credentials={cert,key,...policy}
      const leaf=new X509Certificate(cert)
      if(leaf.checkHost(domain,{subject:'never',wildcards:false})!==domain) throw Error()
      await verify(credentials)
      if(active) active.setSecureContext(credentials)
      else{
        active=https.createServer({...options,...credentials},handler)
        active.maxConnections=64
        active.listen(port,process.env.HOST??'127.0.0.1')
        console.log('HTTPS ready',port)
      }
      previous=raw
      expires=leaf.validToDate.getTime()
      console.log('TLS valid until',leaf.validTo)
    }
  }
  async function refresh(){
    if(active && Date.now()>=expires){
      active.close()
      active.closeAllConnections()
      active=previous=undefined
    }
    try{
      await load('bundle.json')
      failed=false
    }catch{
      if(!failed) console.error('TLS bundle unavailable or invalid, retrying')
      failed=true
      if(!active){
        try{await load('previous.json')}catch{}
      }
    }
    setTimeout(refresh,5000)
  }
  await refresh()
}

if(process.argv[2]==='probe'){
  https.get({hostname:'127.0.0.1',servername:domain,port,path:'/health',rejectUnauthorized:true},
    res=>process.exit(res.statusCode===200?0:1)).on('error',()=>process.exit(1))
}

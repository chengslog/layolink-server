import {execFileSync} from 'node:child_process'
import {resolve} from 'node:path'
import {pathToFileURL} from 'node:url'
import {check} from './exchange.mjs'

// Only immutable CX1 files cross this boundary. Never run a destructive mirror.
export function copyDrive(mode,folder,remote,run=execFileSync){
  check(['send','fetch','inbox','reply'].includes(mode)&&folder&&
    /^[a-zA-Z0-9_-]+:[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/.test(remote))
  const upload=mode==='send'||mode==='reply'
  const suffix=mode==='send'||mode==='inbox'?'up':'down'
  const local=resolve(folder)
  run('rclone',['copy',...(upload?[local,remote]:[remote,local]),'--ignore-existing',
    '--include','/????????-????-????-????-????????????.'+suffix+'.cx'],
    {stdio:'ignore',timeout:120000})
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  try {copyDrive(process.argv[2],process.env.RELAY_DIR,process.env.DRIVE_REMOTE)}
  catch {console.error('drive copy failed or disabled');process.exitCode=1}
}

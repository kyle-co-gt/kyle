import test from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPair, exportPKCS8, jwtVerify } from 'jose'
import { parseEmployeeOperation, requireOwnerClaims, requireRecentOwnerClaims, createEmployee, updateEmployee, handleAdminEmployees, assertOwner } from '../src/adminEmployees.js'
import { SERVER_TIMESTAMP, firestoreAdminStore, firebaseIdentityAdmin } from '../src/adminIdentityStore.js'
import { PRIMARY_OWNER_UID, bootstrapPayroll, issueTemporary, changeInitialPassword, verifyPayrollPassword, payrollValid, loginPayroll, parsePayrollAccess, signPayrollToken, recoverOwner, OWNER_RECOVERY_EMAIL } from '../src/adminPayroll.js'
import worker from '../src/index.js'

const project='kyle-dev-c7f69', baseTime=1700000000000
const claims={sub:PRIMARY_OWNER_UID,email:'owner@example.invalid',email_verified:true,firebase:{sign_in_provider:'password'},auth_time:1700000000}
const id=n=>`00000000-0000-4000-8000-${String(n).padStart(12,'0')}`
const uid=n=>`emp_${id(n)}`
const first=uid(101)
const create=(n=1,extra={})=>parseEmployeeOperation('create',{requestId:id(n),displayName:' Prueba ',role:'reader',areaId:'area1',teamId:'team1',...extra})
const update=(n=2,extra={})=>parseEmployeeOperation('update',{requestId:id(n),uid:first,status:'suspended',revoke:false,...extra})
const status=code=>error=>error.status===code
function fixture({bootstrapped=true}={}) {
  let docs=new Map([
    [`employees/${claims.sub}`,{email:claims.email,...(bootstrapped?{employeeId:'00001'}:{}),displayName:'Owner',role:'owner',status:'active'}],
    ['adminRoles/reader',{name:'Consulta',status:'active',permissions:['areas.read']}],
    ['adminAreas/area1',{name:'Producción',status:'active'}],
    ['adminTeams/team1',{name:'Equipo',status:'active',areaId:'area1'}],
  ])
  if (bootstrapped) { docs.set('employeePayroll/00001',{uid:claims.sub,email:claims.email}); docs.set('adminCounters/employees',{last:1,ownerUid:claims.sub}) }
  const accounts=new Map([[claims.sub,{localId:claims.sub,email:claims.email,emailVerified:true,disabled:false,passwordUpdatedAt:baseTime-1}]])
  const events=[], config={failPassword:false,failRevoke:false,failProvision:false,loseCreateResponse:false,customer:false,collision:false}
  let clock=baseTime, serial=Promise.resolve(), sequence=100
  const store={async transaction(run) {
    const previous=serial; let unlock; serial=new Promise(resolve=>{unlock=resolve}); await previous
    try {
      const writes=[],stamp=new Date(++clock)
      const tx={async get(path){assert.equal(writes.length,0,'Reads must precede writes');return docs.has(path)?structuredClone(docs.get(path)):null},
        create(path,data){writes.push({path,data,create:true})},update(path,data){writes.push({path,data,create:false})}}
      const result=await run(tx), next=new Map(docs)
      for(const w of writes){
        if(config.failProvision && w.path===`employees/${first}` && w.create)throw Error('Firestore unavailable')
        assert.equal(next.has(w.path),!w.create)
        const mapped=Object.fromEntries(Object.entries(w.data).map(([k,v])=>[k,v===SERVER_TIMESTAMP?stamp:structuredClone(v)]))
        next.set(w.path,{...next.get(w.path),...mapped})
      }
      docs=next; return result
    } finally {unlock()}
  }}
  const identity={async byUid(value){return structuredClone(accounts.get(value)||null)},async byEmail(email){return config.collision?{localId:'customer1',email}:structuredClone([...accounts.values()].find(a=>a.email===email)||null)},
    async createDisabled({uid:value,email}){assert.equal(accounts.has(value),false);assert.equal(docs.get(`employees/${value}`).status,'provisioning');accounts.set(value,{localId:value,email,disabled:true,emailVerified:false,passwordUpdatedAt:++clock});events.push('create-disabled');if(config.loseCreateResponse)throw Error('Network')},
    async setPassword(value,password,enable=false){events.push('password');assert.equal(docs.get(`employees/${value}`).mustChangePassword,true);if(config.failPassword)throw Error('Unavailable');const a=accounts.get(value);a.password=password;a.passwordUpdatedAt=++clock;if(enable)a.disabled=false},
    async revoke(value,cutoff){events.push('revoke');assert.ok(docs.get(`employees/${value}`).sessionRevokedAt instanceof Date);if(config.failRevoke)throw Error('Unavailable');accounts.get(value).validSince=String(cutoff)},
    async sendOwnerRecovery(email,ip){events.push({email,ip})}}
  const verify=async({uid:value,email,password})=>{const a=accounts.get(value);if(!a||a.disabled||a.email!==email||a.password!==password)throw Object.assign(Error('Denied'),{status:401});return String(a.passwordUpdatedAt)}
  return {store,identity,claims,accounts,events,config,verify,customerExists:async()=>config.customer,now:()=>new Date(++clock),milliseconds:()=>++clock,newUid:()=>uid(++sequence),get docs(){return docs}}
}
function access(f,input,extra={}){return loginPayroll({store:f.store,input,verify:f.verify,sign:async x=>`mock:${x.uid}:${x.sessionVersion}`,now:f.milliseconds,...extra})}
function change(f,input,extra={}){return changeInitialPassword({store:f.store,identity:f.identity,input,verify:f.verify,now:f.milliseconds,...extra})}

test('strict schemas; employee IDs and recent owner authentication',()=>{
  assert.equal(create().displayName,'Prueba')
  for(const x of [{role:'owner'},{status:'active'},{password:'secret'},{teamId:'team1',areaId:''},{email:'staff@example.invalid'},{employeeId:'00002'},{requestId:'not-uuid'}])assert.throws(()=>create(1,x),status(400))
  for(const x of [{role:'owner',areaId:'',teamId:''},{email:'new@example.invalid'},{status:'provisioning'},{revoke:'true'},{uid:'../path'}])assert.throws(()=>update(2,x),status(400))
  assert.doesNotThrow(()=>requireRecentOwnerClaims(claims,baseTime+1000))
  assert.throws(()=>requireRecentOwnerClaims({...claims,email_verified:false},baseTime),status(403));assert.throws(()=>requireRecentOwnerClaims({...claims,firebase:{sign_in_provider:'custom'}},baseTime),status(403));assert.throws(()=>requireRecentOwnerClaims(claims,baseTime+1800001),status(401))
  for(const x of ['00000','1','000001','1234a',1])assert.equal(payrollValid(x),false)
  for(const x of ['00001','00002','99999'])assert.equal(payrollValid(x),true)
  assert.throws(()=>parsePayrollAccess('login',{employeeId:'00001',password:'x'}),status(400))
  assert.throws(()=>parsePayrollAccess('change',{employeeId:'00002',password:'OldPassword!123',newPassword:'OldPassword!123'}),status(400))
})
test('bootstrap reserves 00001 atomically, preserves owner UID/email and replays without writes',async()=>{
  const f=fixture({bootstrapped:false}), before=structuredClone(f.accounts.get(claims.sub))
  assert.deepEqual(await bootstrapPayroll({...f,assertOwner}),{uid:claims.sub,employeeId:'00001'})
  assert.equal(f.docs.get('adminCounters/employees').last,1);assert.equal(f.docs.get('adminCounters/employees').ownerUid,claims.sub)
  assert.equal(f.docs.get('employeePayroll/00001').uid,claims.sub);assert.deepEqual(f.accounts.get(claims.sub),before)
  assert.equal(f.docs.get(`employees/${claims.sub}`).role,'owner');assert.equal(f.docs.get(`employees/${claims.sub}`).employeeId,'00001')
  assert.deepEqual(await bootstrapPayroll({...f,assertOwner}),{uid:claims.sub,employeeId:'00001'})
  const g=fixture({bootstrapped:false});g.docs.set('employeePayroll/00001',{uid:'different'});await assert.rejects(bootstrapPayroll({...g,assertOwner}),status(503));assert.equal(g.docs.has('adminCounters/employees'),false)
})
test('creation reserves an immutable payroll, creates disabled identity, issues one temporary secret and replays',async()=>{
  const f=fixture(), input=create(), result=await createEmployee({...f,input})
  assert.equal(result.uid,first);assert.equal(result.employeeId,'00002');assert.equal(result.alreadyCompleted,false);assert.ok(result.temporaryPassword.length>=24)
  assert.equal(f.docs.get('employeePayroll/00002').uid,first);assert.equal(f.docs.get('adminCounters/employees').last,2)
  const employee=f.docs.get(`employees/${first}`), credential=f.docs.get(`employeeCredentials/${first}`)
  assert.equal(employee.mustChangePassword,true);assert.equal(employee.sessionVersion,2);assert.equal(employee.status,'active');assert.equal(employee.role,'reader')
  assert.match(employee.email,/@staff\.kyle\.invalid$/);assert.equal(f.accounts.get(first).disabled,false);assert.equal(f.accounts.get(first).emailVerified,false)
  assert.equal(credential.passwordStamp,String(f.accounts.get(first).passwordUpdatedAt));assert.equal(credential.temporaryHash.length,64);assert.ok(!JSON.stringify([...f.docs]).includes(result.temporaryPassword))
  assert.equal(f.docs.get(`adminAudit/staff_${id(1)}`).actorUid,claims.sub);assert.equal(f.docs.get(`adminEmployeeOperations/${id(1)}`).state,'complete')
  assert.deepEqual(f.events,['create-disabled','password','revoke'])
  assert.deepEqual(await createEmployee({...f,input}),{uid:first,employeeId:'00002',alreadyCompleted:true})
  assert.deepEqual(f.events,['create-disabled','password','revoke']);await assert.rejects(createEmployee({...f,input:create(1,{displayName:'Changed'})}),status(409))
})
test('concurrent reservations yield distinct IDs; exhaustion does not recycle identifiers',async()=>{
  const f=fixture(), results=await Promise.all([createEmployee({...f,input:create(1)}),createEmployee({...f,input:create(2)})])
  assert.deepEqual(results.map(r=>r.employeeId).sort(),['00002','00003']);assert.equal(f.docs.get('adminCounters/employees').last,3);assert.notEqual(results[0].uid,results[1].uid)
  f.docs.get('adminCounters/employees').last=99999;await assert.rejects(createEmployee({...f,input:create(3)}),status(409))
  assert.equal(f.docs.get('employeePayroll/00002').uid,results.find(r=>r.employeeId==='00002').uid)
})
test('existing Auth or commercial identity is never adopted, wrong role/owner denied',async()=>{
  const f=fixture();f.config.collision=true;f.accounts.set('customer1',{localId:'customer1',email:'staff@example.invalid',disabled:false})
  await assert.rejects(createEmployee({...f,input:create()}),status(409));assert.equal(f.docs.get(`employees/${first}`).status,'provisioning');assert.equal(f.accounts.get('customer1').disabled,false)
  const g=fixture();g.docs.set(`employees/${claims.sub}`,{email:claims.email,role:'reader',status:'active'});await assert.rejects(createEmployee({...g,input:create()}),status(403))
  const h=fixture();h.docs.set('adminTeams/team1',{status:'active',areaId:'other'});await assert.rejects(createEmployee({...h,input:create()}),status(409));assert.equal(h.docs.get('adminCounters/employees').last,1)
  const k=fixture();k.config.customer=true;await assert.rejects(createEmployee({...k,input:create()}),status(503));assert.equal(k.docs.has(`employees/${first}`),false);assert.equal(k.docs.get('adminCounters/employees').last,1)
  const x=fixture();const fake={...claims,sub:'fake-owner'};x.docs.set('employees/fake-owner',{email:claims.email,role:'owner',status:'active'});await assert.rejects(createEmployee({...x,claims:fake,input:create()}),status(403))
})
test('reservation failure is atomic; lost create response is reconciled; uncertain password write locks',async()=>{
  const f=fixture();f.config.failProvision=true;await assert.rejects(createEmployee({...f,input:create()}),/Firestore unavailable/);assert.equal(f.docs.has('employeePayroll/00002'),false);assert.equal(f.accounts.size,1)
  const g=fixture();g.config.loseCreateResponse=true;const result=await createEmployee({...g,input:create()});assert.equal(result.employeeId,'00002');assert.equal(g.events.filter(e=>e==='create-disabled').length,1)
  const h=fixture();h.config.failPassword=true;await assert.rejects(createEmployee({...h,input:create()}),/Unavailable/);assert.equal(h.docs.get(`employees/${first}`).status,'provisioning');assert.equal(h.docs.get(`employeeCredentials/${first}`).state,'issuing');assert.equal(h.accounts.get(first).disabled,true)
  h.config.failPassword=false;await assert.rejects(createEmployee({...h,input:create()}),status(503));await assert.rejects(updateEmployee({...h,input:update()}),status(503));assert.equal(h.events.filter(e=>e==='password').length,1)
})
test('first sign-in returns no token until the real temporary password is changed; old secret and out-of-band changes fail',async()=>{
  const f=fixture(), created=await createEmployee({...f,input:create()}), employeeId=created.employeeId, password=created.temporaryPassword
  const login={employeeId,password}, personal='MyPersonalPassword!123'
  await assert.rejects(access(f,{employeeId,password:'wrong'}),status(401))
  assert.deepEqual(await access(f,login),{passwordChangeRequired:true})
  await assert.rejects(change(f,{...login,newPassword:password}),status(400))
  await assert.rejects(change(f,{employeeId,password:'wrong',newPassword:personal}),status(401))
  assert.deepEqual(await change(f,{...login,newPassword:personal}),{changed:true})
  const e=f.docs.get(`employees/${first}`);assert.equal(e.mustChangePassword,false);assert.equal(e.sessionVersion,3)
  assert.equal(f.docs.get(`employeeCredentials/${first}`).temporaryHash,'');assert.ok(!JSON.stringify([...f.docs]).includes(personal))
  await assert.rejects(access(f,login),status(401));assert.deepEqual(await access(f,{employeeId,password:personal}),{passwordChangeRequired:false,customToken:`mock:${first}:3`})
  f.accounts.get(first).password='OutsideResetPassword!123';f.accounts.get(first).passwordUpdatedAt+=1000
  await assert.rejects(access(f,{employeeId,password:'OutsideResetPassword!123'}),status(401))
})
test('expired temporary secret, suspended role and failed change deny access; no retry writes after ambiguity',async()=>{
  const f=fixture(), created=await createEmployee({...f,input:create()}), input={employeeId:created.employeeId,password:created.temporaryPassword}
  const credential=f.docs.get(`employeeCredentials/${first}`), expiry=credential.expiresAt;credential.expiresAt=new Date(baseTime)
  await assert.rejects(access(f,input),status(401));await assert.rejects(change(f,{...input,newPassword:'PersonalPassword!123'}),status(401))
  credential.expiresAt=expiry;f.docs.get('adminRoles/reader').status='suspended';await assert.rejects(access(f,input),status(401));f.docs.get('adminRoles/reader').status='active'
  f.config.failPassword=true;await assert.rejects(change(f,{...input,newPassword:'PersonalPassword!123'}),/Unavailable/)
  assert.equal(f.docs.get(`employeeCredentials/${first}`).state,'changing');assert.equal(f.docs.get(`employees/${first}`).mustChangePassword,true)
  await assert.rejects(access(f,input),status(401));await assert.rejects(issueTemporary({...f,uid:first,requestId:id(7),assertOwner}),status(503))
})
test('reset and suspension advance versions, revoke old sessions and preserve payroll; owner cannot be reset',async()=>{
  const f=fixture(), created=await createEmployee({...f,input:create()}), employeeId=created.employeeId
  await change(f,{employeeId,password:created.temporaryPassword,newPassword:'PersonalPassword!123'})
  const result=await issueTemporary({...f,uid:first,requestId:id(5),assertOwner});assert.equal(result.employeeId,employeeId);assert.notEqual(result.temporaryPassword,created.temporaryPassword)
  assert.equal(f.docs.get(`employees/${first}`).sessionVersion,4);assert.equal(f.docs.get(`employees/${first}`).mustChangePassword,true)
  await assert.rejects(access(f,{employeeId,password:'PersonalPassword!123'}),status(401));assert.deepEqual(await access(f,{employeeId,password:result.temporaryPassword}),{passwordChangeRequired:true})
  const replay=await issueTemporary({...f,uid:first,requestId:id(5),assertOwner});assert.equal(replay.alreadyCompleted,true);assert.equal(replay.temporaryPassword,undefined)
  await assert.rejects(issueTemporary({...f,uid:claims.sub,requestId:id(6),assertOwner}),status(403))
  f.config.failRevoke=true;const suspended=await updateEmployee({...f,input:update(8)});assert.equal(suspended.revoked,false);assert.equal(f.docs.get(`employees/${first}`).status,'suspended');assert.equal(f.docs.get(`employees/${first}`).sessionVersion,5)
  await assert.rejects(access(f,{employeeId,password:result.temporaryPassword}),status(401));f.config.failRevoke=false
  assert.equal((await updateEmployee({...f,input:update(8)})).revoked,true);assert.equal(f.docs.get(`employees/${first}`).sessionVersion,5)
  assert.equal((await updateEmployee({...f,input:update(9,{status:'active'})})).revoked,true);assert.equal(f.docs.get(`employees/${first}`).sessionVersion,6)
  assert.equal(f.docs.get(`employees/${first}`).employeeId,employeeId)
  await assert.rejects(updateEmployee({...f,input:update(10,{uid:claims.sub})}),status(403))
})
test('revocation remains available when a role is suspended; reactivation requires active assignments',async()=>{
  const f=fixture();await createEmployee({...f,input:create()});f.docs.get('adminRoles/reader').status='suspended'
  assert.equal((await updateEmployee({...f,input:update(2,{status:'active',revoke:true})})).revoked,true)
  await updateEmployee({...f,input:update(3)});await assert.rejects(updateEmployee({...f,input:update(4,{status:'active'})}),status(409))
})
test('parallel reset cannot overwrite a credential in flight; no login from stale verification',async()=>{
  const f=fixture(), created=await createEmployee({...f,input:create()}), employeeId=created.employeeId, personal='PersonalPassword!123'
  await change(f,{employeeId,password:created.temporaryPassword,newPassword:personal})
  let release,entered;const waiting=new Promise(r=>release=r),started=new Promise(r=>entered=r),original=f.identity.setPassword
  f.identity.setPassword=async(...args)=>{entered();await waiting;return original(...args)}
  const reset=issueTemporary({...f,uid:first,requestId:id(8),assertOwner});await started
  try{await assert.rejects(issueTemporary({...f,uid:first,requestId:id(9),assertOwner}),status(503));await assert.rejects(issueTemporary({...f,uid:first,requestId:id(8),assertOwner}),status(503));await assert.rejects(access(f,{employeeId,password:personal}),status(401))}finally{release()}
  const result=await reset;assert.equal(f.accounts.get(first).password,result.temporaryPassword)
  await change(f,{employeeId,password:result.temporaryPassword,newPassword:personal})
  await assert.rejects(access(f,{employeeId,password:personal},{verify:async values=>{const stamp=await f.verify(values);await updateEmployee({...f,input:update(20)});return stamp}}),status(401))
})
test('REV07 recovery admits only empty payload and the fixed verified owner mailbox',async()=>{
  const f=fixture(), deps={store:f.store,identity:f.identity,ip:'192.0.2.1',ownerUid:claims.sub,input:{}}
  for(const input of [{email:'other@example.invalid'},{email:OWNER_RECOVERY_EMAIL},[],null]) await assert.rejects(recoverOwner({...deps,input}),status(400))
  assert.deepEqual(await recoverOwner(deps),{accepted:true});assert.equal(f.events.length,0)
  f.docs.get(`employees/${claims.sub}`).email=OWNER_RECOVERY_EMAIL
  f.accounts.get(claims.sub).email=OWNER_RECOVERY_EMAIL
  await recoverOwner(deps);assert.equal(f.events.length,0)
  f.docs.get('employeePayroll/00001').email=OWNER_RECOVERY_EMAIL
  f.accounts.get(claims.sub).emailVerified=false;await recoverOwner(deps);assert.equal(f.events.length,0)
  f.accounts.get(claims.sub).emailVerified=true
  assert.deepEqual(await recoverOwner(deps),{accepted:true});assert.deepEqual(f.events,[{email:OWNER_RECOVERY_EMAIL,ip:'192.0.2.1'}])
  f.accounts.get(claims.sub).disabled=true;await recoverOwner(deps);assert.equal(f.events.length,1)
  await assert.rejects(recoverOwner({...deps,ownerUid:'fake-owner'}),status(503))
})
test('Firebase password verification checks the signed DEV identity and authoritative credential stamp',async()=>{
  const email='00000000-0000-4000-8000-000000000001@staff.kyle.invalid', calls=[]
  const options={apiKey:'A'.repeat(30),email,password:'example password',uid:first,authenticate:async()=>({sub:first,email,email_verified:false,firebase:{sign_in_provider:'password'}}),transport:async(url,init)=>{calls.push({url,body:JSON.parse(init.body)});return url.includes('signInWithPassword')?Response.json({localId:first,idToken:'simulated',refreshToken:'private'}):Response.json({users:[{localId:first,email,emailVerified:false,passwordUpdatedAt:baseTime}]})}}
  assert.equal(await verifyPayrollPassword(options),String(baseTime));assert.equal(calls.length,2);assert.deepEqual(calls[1].body,{idToken:'simulated'})
  await assert.rejects(verifyPayrollPassword({...options,authenticate:async()=>null}),status(401));await assert.rejects(verifyPayrollPassword({...options,uid:'different'}),status(401));await assert.rejects(verifyPayrollPassword({...options,authenticate:async()=>({...claims,sub:first,email})}),status(401))
})
test('custom JWT is short-lived, version-bound, and signed only for payroll UIDs in DEV',async()=>{
  const {privateKey,publicKey}=await generateKeyPair('RS256',{extractable:true})
  const email='dev-identity@kyle-dev-c7f69.iam.gserviceaccount.com',env={FIREBASE_PROJECT_ID:project,GOOGLE_AUTH_CLIENT_EMAIL:email,GOOGLE_AUTH_PRIVATE_KEY:await exportPKCS8(privateKey)}
  const token=await signPayrollToken(env,{uid:first,sessionVersion:7})
  const {payload}=await jwtVerify(token,publicKey,{issuer:email,subject:email,audience:'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit'})
  assert.equal(payload.uid,first);assert.deepEqual(payload.claims,{kyleEmployeeSession:7});assert.equal(payload.exp-payload.iat,300)
  await assert.rejects(signPayrollToken(env,{uid:claims.sub,sessionVersion:7}),status(503));await assert.rejects(signPayrollToken({...env,FIREBASE_PROJECT_ID:'prod'},{uid:first,sessionVersion:7}),status(503))
})
test('Firestore adapter retains atomic transactions, masks and authoritative timestamp transforms',async()=>{
  const calls=[],fake=async(url,init)=>{calls.push({url,body:init.body?JSON.parse(init.body):null});if(url.endsWith(':beginTransaction'))return Response.json({transaction:'abc+/='});if(url.includes('?transaction='))return Response.json({fields:{status:{stringValue:'active'}}});return Response.json({})}
  const store=firestoreAdminStore(project,'fake-token',fake)
  await store.transaction(async tx=>{assert.deepEqual(await tx.get('employees/staff'),{status:'active'});tx.update('employees/staff',{status:'suspended',sessionRevokedAt:SERVER_TIMESTAMP});tx.create('adminAudit/id',{actorUid:claims.sub})})
  assert.ok(calls[1].url.includes('abc%2B%2F%3D'));const commit=calls[2].body;assert.equal(commit.transaction,'abc+/=');assert.deepEqual(commit.writes[0].updateMask.fieldPaths,['status']);assert.deepEqual(commit.writes[0].updateTransforms,[{fieldPath:'sessionRevokedAt',setToServerValue:'REQUEST_TIME'}]);assert.deepEqual(commit.writes[1].currentDocument,{exists:false})
})
test('Identity adapter uses explicit DEV project, unverified disabled account, and minimum revocation',async()=>{
  const calls=[],fake=async(url,init)=>{calls.push({url,body:JSON.parse(init.body)});return Response.json({localId:first})}
  const api=firebaseIdentityAdmin(project,'fake-token',fake)
  assert.equal(await api.createDisabled({uid:first,email:'staff@example.invalid',displayName:'Test'}),undefined)
  assert.equal(calls[0].body.disabled,true);assert.equal(calls[0].body.emailVerified,false);assert.ok(calls[0].body.password.length>60)
  await api.setPassword(first,'NewPassword!123',true);assert.equal(calls[1].body.disableUser,false)
  await api.revoke(first,1700000001,{validSince:'1700000002'});assert.equal(calls[2].body.validSince,'1700000002')
  await api.sendOwnerRecovery(claims.email,'192.0.2.1');assert.ok(calls[3].url.endsWith(`/projects/${project}/accounts:sendOobCode`));assert.deepEqual(calls[3].body,{requestType:'PASSWORD_RESET',email:claims.email,userIp:'192.0.2.1',returnOobLink:false})
})
test('Worker routes fail closed for environment, owner authorization, rate limit and unapproved origin',async()=>{
  const json=(body,status=200)=>Response.json(body,{status}),fail=(message,status)=>json({error:message},status),env={FIREBASE_PROJECT_ID:project,ADMIN_EMPLOYEES_ENABLED:'true',ADMIN_OWNER_UID:PRIMARY_OWNER_UID}
  const deps={project,authenticate:async()=>null,getAccessToken:async()=>{throw Error('Must not request token')},checkRegistrationRateLimit:async()=>null,json,fail}
  const req=(action='create',body={})=>new Request(`https://worker.invalid/admin/employees/${action}`,{method:'POST',body:JSON.stringify(body)})
  assert.equal((await handleAdminEmployees(req(),{...env,FIREBASE_PROJECT_ID:'other'},'create',deps)).status,503)
  assert.equal((await handleAdminEmployees(req(),{...env,ADMIN_OWNER_UID:'other'},'create',deps)).status,503)
  assert.equal((await handleAdminEmployees(req(),{...env,ADMIN_EMPLOYEES_ENABLED:'false'},'create',deps)).status,503)
  assert.equal((await handleAdminEmployees(req(),env,'create',deps)).status,403)
  assert.equal((await handleAdminEmployees(req('reset'),env,'reset',deps)).status,403)
  let recoveryTokenCalls=0
  const recoveryDeps={...deps,getAccessToken:async()=>{recoveryTokenCalls++;throw Error('simulated unavailable')}}
  assert.equal((await handleAdminEmployees(req('owner-recovery',{email:OWNER_RECOVERY_EMAIL}),env,'owner-recovery',recoveryDeps)).status,400)
  assert.equal(recoveryTokenCalls,0)
  const recoveryResponse=await handleAdminEmployees(req('owner-recovery'),env,'owner-recovery',recoveryDeps)
  assert.deepEqual(await recoveryResponse.json(),{accepted:true});assert.equal(recoveryTokenCalls,1)
  const keys=[], limited={...deps,checkRegistrationRateLimit:async(e,key)=>{keys.push(key);return key.startsWith('admin-auth-payroll:')?new Response('',{status:429}):null}}
  assert.equal((await handleAdminEmployees(req('login',{employeeId:'00002',password:'test'}),env,'login',limited)).status,429);assert.ok(keys.includes('admin-auth-ip:unknown'));assert.ok(keys.includes('admin-auth-payroll:00002'))
  assert.equal((await worker.fetch(new Request(req('login').url,{method:'POST',headers:{Origin:'https://other.invalid'},body:'{}'}),env)).status,403)
  const preflight=await worker.fetch(new Request(req('login').url,{method:'OPTIONS',headers:{Origin:'http://localhost:5173'}}),env);assert.equal(preflight.status,204);assert.equal(preflight.headers.get('access-control-allow-origin'),'http://localhost:5173')
  assert.equal((await worker.fetch(req(),env)).status,403)
})

// REV03: the public denial stays generic while internal logs use fixed, safe labels.
test('REV03 distinguishes payroll, role, credential and password failures without logging request data',async t=>{
  const f=fixture(), created=await createEmployee({...f,input:create()}), input={employeeId:created.employeeId,password:created.temporaryPassword}
  const logs=[];t.mock.method(console,'warn',(...args)=>logs.push(args.join(' ')))
  const message='No se pudo iniciar sesión. Comprueba tus credenciales o contacta a Administración.'
  const reject=async(p,stage)=>{
    logs.length=0
    await assert.rejects(p,e=>e.status===401&&e.message===message)
    assert.ok(logs.includes(`[ADMIN_AUTH_REV03] ${stage}`),JSON.stringify(logs))
    assert.ok(logs.every(line=>!line.includes(input.password)&&!line.includes(first)&&!line.includes(input.employeeId)))
  }
  await reject(access(f,{...input,employeeId:'99999'}),'PAYROLL_LOOKUP_FAILED')
  await reject(access(f,{...input,password:'wrong-test-secret'}),'TEMP_PASSWORD_CHECK_FAILED')
  const role=f.docs.get('adminRoles/reader');role.status='suspended'
  await reject(access(f,input),'ROLE_VALIDATION_FAILED');role.status='active'
  const credential=f.docs.get(`employeeCredentials/${first}`);credential.state='issuing'
  await reject(access(f,input),'CREDENTIAL_STATE_FAILED');credential.state='ready'
  const expiry=credential.expiresAt;credential.expiresAt=new Date(0)
  await reject(access(f,input),'TEMP_PASSWORD_STATE_FAILED');credential.expiresAt=expiry
  await reject(access(f,input,{verify:async()=>String(baseTime-10)}),'PASSWORD_STAMP_MISMATCH')
  logs.length=0
  assert.deepEqual(await access(f,input),{passwordChangeRequired:true})
  assert.deepEqual(logs,['[ADMIN_AUTH_REV03] PASSWORD_CHANGE_REQUIRED'])
})

test('REV03 upstream errors are allowlisted and never expose provider bodies, credentials or tokens',async t=>{
  const email='00000000-0000-4000-8000-000000000001@staff.kyle.invalid', password='private-test-password', token='private-test-token', apiKey='Z'.repeat(39)
  const logs=[];t.mock.method(console,'warn',(...args)=>logs.push(args.join(' ')))
  const options={apiKey,email,password,uid:first,authenticate:async()=>({sub:first,email,email_verified:false,firebase:{sign_in_provider:'password'}})}
  const deniedResponse=message=>Response.json({error:{message,details:[{reason:'UNRECOGNIZED',metadata:{password,token,apiKey,email}}]}},{status:400})
  await assert.rejects(verifyPayrollPassword({...options,transport:async()=>deniedResponse('INVALID_LOGIN_CREDENTIALS')}),status(401))
  assert.deepEqual(logs,['[ADMIN_AUTH_REV03] FIREBASE_SIGN_IN_HTTP_400_INVALID_LOGIN_CREDENTIALS','[ADMIN_AUTH_REV03] FIREBASE_SIGN_IN_FAILED'])
  logs.length=0
  await assert.rejects(verifyPayrollPassword({...options,transport:async()=>deniedResponse(`unknown ${password} ${token} ${email}`)}),status(401))
  assert.deepEqual(logs,['[ADMIN_AUTH_REV03] FIREBASE_SIGN_IN_HTTP_400_OTHER','[ADMIN_AUTH_REV03] FIREBASE_SIGN_IN_FAILED'])
  logs.length=0
  await assert.rejects(verifyPayrollPassword({...options,transport:async url=>url.includes('signInWithPassword')?Response.json({localId:first,idToken:token}):deniedResponse('INVALID_ID_TOKEN')}),status(401))
  assert.deepEqual(logs,['[ADMIN_AUTH_REV03] FIREBASE_LOOKUP_HTTP_400_INVALID_ID_TOKEN','[ADMIN_AUTH_REV03] FIREBASE_LOOKUP_FAILED'])
  logs.length=0
  await assert.rejects(verifyPayrollPassword({...options,authenticate:async()=>null,transport:async()=>Response.json({localId:first,idToken:token})}),status(401))
  assert.deepEqual(logs,['[ADMIN_AUTH_REV03] TOKEN_VALIDATION_FAILED'])
  logs.length=0
  await assert.rejects(verifyPayrollPassword({...options,transport:async url=>url.includes('signInWithPassword')?Response.json({localId:first,idToken:token}):Response.json({users:[{localId:first,email,emailVerified:false}]})}),status(503))
  assert.deepEqual(logs,['[ADMIN_AUTH_REV03] PASSWORD_STAMP_UNAVAILABLE'])
})

test('REV04 logs unexpected route failures without leaking exception messages',async t=>{
  const logs=[];t.mock.method(console,'warn',(...args)=>logs.push(args.join(' ')))
  const sensitive='secret-test-value-not-for-logs',json=(body,status=200)=>Response.json(body,{status}),fail=(message,status)=>json({error:message},status)
  const env={FIREBASE_PROJECT_ID:project,ADMIN_EMPLOYEES_ENABLED:'true',ADMIN_OWNER_UID:PRIMARY_OWNER_UID}
  const deps={project,authenticate:async()=>null,getAccessToken:async()=>{throw new TypeError(sensitive)},checkRegistrationRateLimit:async()=>null,json,fail}
  const request=new Request('https://worker.invalid/admin/employees/login',{method:'POST',body:JSON.stringify({employeeId:'00002',password:sensitive})})
  const result=await handleAdminEmployees(request,env,'login',deps)
  assert.equal(result.status,503);assert.ok(!(await result.text()).includes(sensitive))
  assert.deepEqual(logs,['[ADMIN_AUTH_REV04] ROUTE_login DATASTORE_TOKEN TYPE_ERROR'])
})
test('REV04 identifies adapter transport, HTTP and JSON errors without logging payloads',async t=>{
  const logs=[];t.mock.method(console,'warn',(...args)=>logs.push(args.join(' ')))
  const privateValue='private-test-value'
  const store=firestoreAdminStore(project,privateValue,async()=>{throw new Error(privateValue)})
  await assert.rejects(store.transaction(async()=>{}))
  assert.deepEqual(logs,['[ADMIN_AUTH_REV04] FIRESTORE_BEGIN_EXCEPTION']);logs.length=0
  const identity=firebaseIdentityAdmin(project,privateValue,async()=>Response.json({error:{message:privateValue}},{status:403}))
  await assert.rejects(identity.byUid(first),status(503));assert.deepEqual(logs,['[ADMIN_AUTH_REV04] AUTH_ADMIN_LOOKUP_HTTP_403']);logs.length=0
  const badStore=firestoreAdminStore(project,privateValue,async()=>new Response(privateValue))
  await assert.rejects(badStore.transaction(async()=>{}));assert.deepEqual(logs,['[ADMIN_AUTH_REV04] FIRESTORE_BEGIN_JSON_EXCEPTION'])
})
test('REV04 observes provider transport errors before generic route response',async t=>{
  const logs=[];t.mock.method(console,'warn',(...args)=>logs.push(args.join(' ')))
  const secret='not-for-logs',email='00000000-0000-4000-8000-000000000001@staff.kyle.invalid'
  await assert.rejects(verifyPayrollPassword({apiKey:'A'.repeat(39),email,password:secret,uid:first,authenticate:async()=>null,transport:async()=>{throw new TypeError(secret)}}))
  assert.deepEqual(logs,['[ADMIN_AUTH_REV04] FIREBASE_SIGN_IN_TRANSPORT_EXCEPTION'])
})

// REV05: simulate Workers' receiver requirement and pre-fetch rejection of redirect:error.
test('REV05 default transport preserves global receiver and uses compatible manual redirect mode',async t=>{
  const email='00000000-0000-4000-8000-000000000001@staff.kyle.invalid', token='test-token', calls=[]
  t.mock.method(globalThis,'fetch',function(url,options){
    assert.equal(this,globalThis)
    assert.equal(options.redirect,'manual')
    calls.push(url)
    return Promise.resolve(url.includes('signInWithPassword')?Response.json({localId:first,idToken:token}):Response.json({users:[{localId:first,email,emailVerified:false,passwordUpdatedAt:baseTime}]}))
  })
  assert.equal(await verifyPayrollPassword({apiKey:'A'.repeat(39),email,password:'test-password',uid:first,authenticate:async()=>({sub:first,email,email_verified:false,firebase:{sign_in_provider:'password'}})}),String(baseTime))
  assert.equal(calls.length,2)
})
test('REV05 rejects redirects at either Firebase endpoint without following or logging location',async t=>{
  const email='00000000-0000-4000-8000-000000000001@staff.kyle.invalid',logs=[]
  t.mock.method(console,'warn',(...args)=>logs.push(args.join(' ')))
  const options={apiKey:'A'.repeat(39),email,password:'test-password',uid:first,authenticate:async()=>({sub:first,email,email_verified:false,firebase:{sign_in_provider:'password'}})}
  for(const stage of ['SIGN_IN','LOOKUP']){
    let calls=0;logs.length=0
    await assert.rejects(verifyPayrollPassword({...options,transport:async(url,init)=>{
      assert.equal(init.redirect,'manual');calls++
      if(stage==='LOOKUP'&&calls===1)return Response.json({localId:first,idToken:'test-token'})
      return new Response(null,{status:307,headers:{Location:'https://untrusted.invalid/private'}})
    }}),status(503))
    assert.equal(calls,stage==='SIGN_IN'?1:2)
    assert.deepEqual(logs,[`[ADMIN_AUTH_REV03] FIREBASE_${stage}_REDIRECT_BLOCKED`])
  }
})


test('REV06 ordinary owner sessions remain valid; sensitive window is 30 minutes, not token refresh time',()=>{
  assert.doesNotThrow(()=>requireOwnerClaims(claims,baseTime+8*3600000))
  assert.doesNotThrow(()=>requireRecentOwnerClaims(claims,baseTime+1800000))
  assert.throws(()=>requireRecentOwnerClaims({...claims,iat:Math.floor((baseTime+1800001)/1000)},baseTime+1800001),e=>e.status===401&&e.code==='OWNER_REAUTH_REQUIRED')
  for(const c of [{...claims,sub:'other'},{...claims,email_verified:false},{...claims,auth_time:undefined},{...claims,auth_time:claims.auth_time+31},{...claims,firebase:{sign_in_provider:'custom'}}]) assert.throws(()=>requireOwnerClaims(c,baseTime),status(403))
})
test('REV06 distinguishes ordinary assignments from sensitive updates using persisted state and same request on retry',async()=>{
  const f=fixture();await createEmployee({...f,input:create()})
  const late=()=>new Date(baseTime+3600000), fresh={...claims,auth_time:claims.auth_time+3600}
  const ordinary=update(61,{status:'active',role:'reader',areaId:'',teamId:''})
  assert.equal((await updateEmployee({...f,input:ordinary,now:late})).revoked,true)
  assert.equal(f.docs.get(`adminEmployeeOperations/${id(61)}`).requiresRecentIdentity,false)
  const before=structuredClone([...f.docs]), eventCount=f.events.length
  const sensitive=update(62)
  await assert.rejects(updateEmployee({...f,input:sensitive,now:late}),e=>e.status===401&&e.code==='OWNER_REAUTH_REQUIRED')
  assert.deepEqual([...f.docs],before);assert.equal(f.events.length,eventCount)
  assert.equal((await updateEmployee({...f,input:sensitive,claims:fresh,now:late})).revoked,true)
  assert.equal(f.docs.get(`adminEmployeeOperations/${id(62)}`).requiresRecentIdentity,true)
  await assert.rejects(updateEmployee({...f,input:sensitive,now:late}),e=>e.code==='OWNER_REAUTH_REQUIRED')
  assert.equal((await updateEmployee({...f,input:sensitive,claims:fresh,now:late})).alreadyCompleted,true)
  await assert.rejects(updateEmployee({...f,input:update(63,{status:'active'}),now:late}),e=>e.code==='OWNER_REAUTH_REQUIRED')
  await assert.rejects(updateEmployee({...f,input:update(64,{revoke:true}),now:late}),e=>e.code==='OWNER_REAUTH_REQUIRED')
  f.docs.set('adminRoles/other',{name:'Otro',status:'active',permissions:[]})
  await assert.rejects(updateEmployee({...f,input:update(65,{role:'other',areaId:'',teamId:''}),now:late}),e=>e.code==='OWNER_REAUTH_REQUIRED')
})
test('REV06 reset freshness is checked before credential lock and external password mutation',async()=>{
  const f=fixture();await createEmployee({...f,input:create()})
  const before=structuredClone([...f.docs]), events=f.events.length, late=()=>new Date(baseTime+3600000)
  const args={...f,uid:first,requestId:id(66),assertOwner,authorizePrepare:requireRecentOwnerClaims,now:late}
  await assert.rejects(issueTemporary(args),e=>e.status===401&&e.code==='OWNER_REAUTH_REQUIRED')
  assert.deepEqual([...f.docs],before);assert.equal(f.events.length,events)
  const result=await issueTemporary({...args,claims:{...claims,auth_time:claims.auth_time+3600}})
  assert.equal(result.employeeId,'00002');assert.ok(result.temporaryPassword)
})

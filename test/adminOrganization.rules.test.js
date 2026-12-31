import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { PRIMARY_OWNER_UID } from '../src/app/adminAccessPolicy.js'

// Explicit opt-in: never points at a real Firebase project.
const enabled = process.env.KYLE_RULES_TEST === '1'
test('Firestore organization authorization and atomic audit', {skip: !enabled}, async () => {
  if (!['127.0.0.1:8080','localhost:8080'].includes(process.env.FIRESTORE_EMULATOR_HOST)) throw new Error('Local emulator required on port 8080')
  const { initializeTestEnvironment, assertSucceeds, assertFails } = await import('@firebase/rules-unit-testing')
  const { doc, getDoc, getDocs, collection, setDoc, updateDoc, writeBatch, serverTimestamp, deleteDoc, Timestamp } = await import('firebase/firestore')
  const env = await initializeTestEnvironment({projectId:'demo-kyle-admin', firestore:{rules:await readFile(new URL('../firestore.rules',import.meta.url),'utf8')}})
  try {
    await env.clearFirestore()
    const ownerUid=PRIMARY_OWNER_UID, staffUid='emp_00000000-0000-4000-8000-000000000001', suspendedUid='emp_00000000-0000-4000-8000-000000000002'
    const staffEmail='00000000-0000-4000-8000-000000000003@staff.kyle.invalid', suspendedEmail='00000000-0000-4000-8000-000000000004@staff.kyle.invalid'
    const profile = (email,role,status='active') => ({email,role,status,displayName:'Test',...(role==='owner'?{employeeId:'00001'}:{employeeId:status==='suspended'?'00003':'00002',mustChangePassword:false,sessionVersion:3})})
    await env.withSecurityRulesDisabled(async ctx => {
      const db=ctx.firestore()
      await Promise.all([
        setDoc(doc(db,'employees',ownerUid),profile('owner@example.invalid','owner')),
        setDoc(doc(db,'employees',staffUid),profile(staffEmail,'reader')),
        setDoc(doc(db,'employees',suspendedUid),profile(suspendedEmail,'reader','suspended')),
        setDoc(doc(db,'adminRoles','reader'),{name:'Consulta',status:'active',permissions:['areas.read']}),
      ])
    })
    const context = (uid,email,provider='password',verified=true,authTime=1700000000,version) => env.authenticatedContext(uid,{email,email_verified:verified,auth_time:authTime,firebase:{sign_in_provider:provider},...(version===undefined?{}:{kyleEmployeeSession:version})}).firestore()
    const oldOwner=context(ownerUid,'owner@example.invalid'), owner=context(ownerUid,'owner@example.invalid','password',true,Math.floor(Date.now()/1000)), staff=context(staffUid,staffEmail,'custom',false,1700000000,3), client=context('client1','client@example.invalid'), suspended=context(suspendedUid,suspendedEmail,'custom',false,1700000000,3)
    const google=context(ownerUid,'owner@example.invalid','google.com'), unverified=context(ownerUid,'owner@example.invalid','password',false), mismatch=context(ownerUid,'other@example.invalid')
    const rawPassword=context(staffUid,staffEmail,'password',false), stale=context(staffUid,staffEmail,'custom',false,1700000000,2), noVersion=context(staffUid,staffEmail,'custom',false)
    const anon=env.unauthenticatedContext().firestore()
    function areaBatch(db,id,auditId,action='create', name='Producción') {
      const b=writeBatch(db), target=doc(db,'adminAreas',id)
      const fields={name,status:'active',lastAuditId:auditId,updatedAt:serverTimestamp()}
      if(action==='create') b.set(target,fields); else b.update(target,fields)
      b.set(doc(db,'adminAudit',auditId),{actorUid:ownerUid,targetCollection:'adminAreas',targetId:id,action,at:serverTimestamp()})
      return b.commit()
    }
    await assertSucceeds(areaBatch(oldOwner,'area1','event1'))
    await assertSucceeds(getDocs(collection(oldOwner,'adminRoles')))
    await assertSucceeds(getDocs(collection(staff,'adminAreas')))
    for(const db of [client,suspended,google,unverified,mismatch,anon,rawPassword,stale,noVersion]) await assertFails(getDoc(doc(db,'adminAreas','area1')))
    await assertFails(getDoc(doc(rawPassword,'employees',staffUid)))
    await assertFails(getDocs(collection(staff,'employees')))
    await assertFails(getDocs(collection(staff,'adminAudit')))
    await assertSucceeds(getDoc(doc(staff,'adminRoles','reader')))
    await assertFails(areaBatch(staff,'area2','event2'))
    await assertFails(updateDoc(doc(owner,'adminAreas','area1'),{name:'Sin auditoría'}))
    await assertFails(areaBatch(owner,'area1','event1','update'))
    await assertSucceeds(areaBatch(owner,'area1','event3','update','Operaciones'))
    await assertFails(deleteDoc(doc(owner,'adminAreas','area1')))
    await assertFails(deleteDoc(doc(owner,'adminAudit','event1')))
    await assertFails(setDoc(doc(client,'employees','client1'),profile('client@example.invalid','owner')))
    await assertFails(setDoc(doc(owner,'employees','another'),profile('another@example.invalid','owner')))
    await assertFails(updateDoc(doc(staff,'employees',staffUid),{role:'owner'}))
    await assertFails(updateDoc(doc(owner,'employees',ownerUid),{status:'suspended'}))
    const own = writeBatch(owner)
    own.update(doc(owner,'employees',ownerUid),{role:'reader',status:'suspended',areaId:'',teamId:'',lastAuditId:'ownerEvent',updatedAt:serverTimestamp()})
    own.set(doc(owner,'adminAudit','ownerEvent'),{actorUid:ownerUid,targetCollection:'employees',targetId:ownerUid,action:'update',at:serverTimestamp()})
    await assertFails(own.commit())
    const badRole = writeBatch(owner)
    badRole.set(doc(owner,'adminRoles','bad'),{name:'Inválido',status:'active',permissions:['employees.write'],lastAuditId:'badRoleEvent',updatedAt:serverTimestamp()})
    badRole.set(doc(owner,'adminAudit','badRoleEvent'),{actorUid:ownerUid,targetCollection:'adminRoles',targetId:'bad',action:'create',at:serverTimestamp()})
    await assertFails(badRole.commit())
    const badTeam = writeBatch(owner)
    badTeam.set(doc(owner,'adminTeams','bad'),{name:'Inválido',status:'active',areaId:'nonexistent',lastAuditId:'badTeamEvent',updatedAt:serverTimestamp()})
    badTeam.set(doc(owner,'adminAudit','badTeamEvent'),{actorUid:ownerUid,targetCollection:'adminTeams',targetId:'bad',action:'create',at:serverTimestamp()})
    await assertFails(badTeam.commit())
    await assertFails(setDoc(doc(owner,'adminAudit','fakeEvent'),{actorUid:ownerUid,targetCollection:'adminAreas',targetId:'area1',action:'update',at:serverTimestamp()}))
    const roleBatch = (status,id,db=owner) => {
      const b=writeBatch(db)
      b.update(doc(db,'adminRoles','reader'),{status,lastAuditId:id,updatedAt:serverTimestamp()})
      b.set(doc(db,'adminAudit',id),{actorUid:ownerUid,targetCollection:'adminRoles',targetId:'reader',action:'update',at:serverTimestamp()})
      return b.commit()
    }
    await assertFails(roleBatch('suspended','oldRoleEvent',oldOwner))
    const roleCreate = (db,id,auditId) => {
      const batch=writeBatch(db)
      batch.set(doc(db,'adminRoles',id),{name:'Nuevo',status:'active',permissions:['areas.read'],lastAuditId:auditId,updatedAt:serverTimestamp()})
      batch.set(doc(db,'adminAudit',auditId),{actorUid:ownerUid,targetCollection:'adminRoles',targetId:id,action:'create',at:serverTimestamp()})
      return batch.commit()
    }
    await assertFails(roleCreate(oldOwner,'oldRole','oldRoleCreate'))
    await assertSucceeds(roleCreate(owner,'newRole','newRoleCreate'))
    await assertSucceeds(roleBatch('suspended','roleEvent1'))
    await assertFails(getDoc(doc(staff,'adminAreas','area1')))
    await assertSucceeds(roleBatch('active','roleEvent2'))
    await assertSucceeds(getDoc(doc(staff,'adminAreas','area1')))
    const b=writeBatch(owner)
    b.update(doc(owner,'employees',staffUid),{role:'reader',status:'suspended',areaId:'',teamId:'',lastAuditId:'event4',updatedAt:serverTimestamp()})
    b.set(doc(owner,'adminAudit','event4'),{actorUid:ownerUid,targetCollection:'employees',targetId:staffUid,action:'update',at:serverTimestamp()})
    await assertFails(b.commit()) // even the owner cannot bypass the Worker
    await assertFails(setDoc(doc(owner,'adminEmployeeOperations','op1'),{state:'complete'}))
    await assertFails(getDoc(doc(owner,'adminEmployeeOperations','op1')))
    for(const collectionName of ['employeePayroll','employeeCredentials','adminCounters']) {
      await assertFails(setDoc(doc(owner,collectionName,'private'),{test:true}))
      await assertFails(getDoc(doc(owner,collectionName,'private')))
      await assertFails(getDocs(collection(staff,collectionName)))
    }
    await env.withSecurityRulesDisabled(async ctx=>{await updateDoc(doc(ctx.firestore(),'employees',staffUid),{mustChangePassword:true,sessionVersion:4})})
    const pending=context(staffUid,staffEmail,'custom',false,1700000000,4)
    await assertFails(getDoc(doc(pending,'adminAreas','area1')))
    await env.withSecurityRulesDisabled(async ctx=>{await updateDoc(doc(ctx.firestore(),'employees',staffUid),{mustChangePassword:false,sessionVersion:5})})
    const changed=context(staffUid,staffEmail,'custom',false,1700000000,5)
    await assertSucceeds(getDoc(doc(changed,'adminAreas','area1')))
    await assertFails(getDoc(doc(staff,'adminAreas','area1')))
    const cutoff = Timestamp.fromMillis(1700000010500)
    await env.withSecurityRulesDisabled(async ctx => {
      await updateDoc(doc(ctx.firestore(),'employees',staffUid),{status:'suspended',sessionRevokedAt:cutoff,sessionVersion:6})
    })
    await assertFails(getDoc(doc(staff,'adminAreas','area1')))
    await assertSucceeds(getDoc(doc(staff,'employees',staffUid)))
    await env.withSecurityRulesDisabled(async ctx => {
      await updateDoc(doc(ctx.firestore(),'employees',staffUid),{status:'active',sessionVersion:7})
    })
    await assertFails(getDoc(doc(staff,'adminAreas','area1')))
    const fresh = context(staffUid,staffEmail,'custom',false,1700000011,7)
    await assertSucceeds(getDoc(doc(fresh,'adminAreas','area1')))
    await assertFails(setDoc(doc(owner,'customerAccounts',ownerUid),{}))
  } finally { await env.cleanup() }
})

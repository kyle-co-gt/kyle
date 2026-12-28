import test from 'node:test'
import { readFile } from 'node:fs/promises'

// Explicit opt-in: never points at a real Firebase project.
const enabled = process.env.KYLE_RULES_TEST === '1'
test('Firestore organization authorization and atomic audit', {skip: !enabled}, async () => {
  if (!['127.0.0.1:8080','localhost:8080'].includes(process.env.FIRESTORE_EMULATOR_HOST)) throw new Error('Local emulator required on port 8080')
  const { initializeTestEnvironment, assertSucceeds, assertFails } = await import('@firebase/rules-unit-testing')
  const { doc, getDoc, getDocs, collection, setDoc, updateDoc, writeBatch, serverTimestamp, deleteDoc } = await import('firebase/firestore')
  const env = await initializeTestEnvironment({projectId:'demo-kyle-admin', firestore:{rules:await readFile(new URL('../firestore.rules',import.meta.url),'utf8')}})
  try {
    await env.clearFirestore()
    const profile = (email,role,status='active') => ({email,role,status,displayName:'Test'})
    await env.withSecurityRulesDisabled(async ctx => {
      const db=ctx.firestore()
      await Promise.all([
        setDoc(doc(db,'employees','owner1'),profile('owner@example.invalid','owner')),
        setDoc(doc(db,'employees','staff1'),profile('staff@example.invalid','reader')),
        setDoc(doc(db,'employees','suspended1'),profile('suspended@example.invalid','reader','suspended')),
        setDoc(doc(db,'adminRoles','reader'),{name:'Consulta',status:'active',permissions:['areas.read']}),
      ])
    })
    const context = (uid,email,provider='password',verified=true) => env.authenticatedContext(uid,{email,email_verified:verified,firebase:{sign_in_provider:provider}}).firestore()
    const owner=context('owner1','owner@example.invalid'), staff=context('staff1','staff@example.invalid'), client=context('client1','client@example.invalid'), suspended=context('suspended1','suspended@example.invalid')
    const google=context('owner1','owner@example.invalid','google.com'), unverified=context('owner1','owner@example.invalid','password',false), mismatch=context('owner1','other@example.invalid')
    const anon=env.unauthenticatedContext().firestore()
    function areaBatch(db,id,auditId,action='create', name='Producción') {
      const b=writeBatch(db), target=doc(db,'adminAreas',id)
      const fields={name,status:'active',lastAuditId:auditId,updatedAt:serverTimestamp()}
      if(action==='create') b.set(target,fields); else b.update(target,fields)
      b.set(doc(db,'adminAudit',auditId),{actorUid:'owner1',targetCollection:'adminAreas',targetId:id,action,at:serverTimestamp()})
      return b.commit()
    }
    await assertSucceeds(areaBatch(owner,'area1','event1'))
    await assertSucceeds(getDocs(collection(staff,'adminAreas')))
    for(const db of [client,suspended,google,unverified,mismatch,anon]) await assertFails(getDoc(doc(db,'adminAreas','area1')))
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
    await assertFails(updateDoc(doc(staff,'employees','staff1'),{role:'owner'}))
    await assertFails(updateDoc(doc(owner,'employees','owner1'),{status:'suspended'}))
    const own = writeBatch(owner)
    own.update(doc(owner,'employees','owner1'),{role:'reader',status:'suspended',areaId:'',teamId:'',lastAuditId:'ownerEvent',updatedAt:serverTimestamp()})
    own.set(doc(owner,'adminAudit','ownerEvent'),{actorUid:'owner1',targetCollection:'employees',targetId:'owner1',action:'update',at:serverTimestamp()})
    await assertFails(own.commit())
    const badRole = writeBatch(owner)
    badRole.set(doc(owner,'adminRoles','bad'),{name:'Inválido',status:'active',permissions:['employees.write'],lastAuditId:'badRoleEvent',updatedAt:serverTimestamp()})
    badRole.set(doc(owner,'adminAudit','badRoleEvent'),{actorUid:'owner1',targetCollection:'adminRoles',targetId:'bad',action:'create',at:serverTimestamp()})
    await assertFails(badRole.commit())
    const badTeam = writeBatch(owner)
    badTeam.set(doc(owner,'adminTeams','bad'),{name:'Inválido',status:'active',areaId:'nonexistent',lastAuditId:'badTeamEvent',updatedAt:serverTimestamp()})
    badTeam.set(doc(owner,'adminAudit','badTeamEvent'),{actorUid:'owner1',targetCollection:'adminTeams',targetId:'bad',action:'create',at:serverTimestamp()})
    await assertFails(badTeam.commit())
    await assertFails(setDoc(doc(owner,'adminAudit','fakeEvent'),{actorUid:'owner1',targetCollection:'adminAreas',targetId:'area1',action:'update',at:serverTimestamp()}))
    const roleBatch = (status,id) => {
      const b=writeBatch(owner)
      b.update(doc(owner,'adminRoles','reader'),{status,lastAuditId:id,updatedAt:serverTimestamp()})
      b.set(doc(owner,'adminAudit',id),{actorUid:'owner1',targetCollection:'adminRoles',targetId:'reader',action:'update',at:serverTimestamp()})
      return b.commit()
    }
    await assertSucceeds(roleBatch('suspended','roleEvent1'))
    await assertFails(getDoc(doc(staff,'adminAreas','area1')))
    await assertSucceeds(roleBatch('active','roleEvent2'))
    await assertSucceeds(getDoc(doc(staff,'adminAreas','area1')))
    const b=writeBatch(owner)
    b.update(doc(owner,'employees','staff1'),{role:'reader',status:'suspended',areaId:'',teamId:'',lastAuditId:'event4',updatedAt:serverTimestamp()})
    b.set(doc(owner,'adminAudit','event4'),{actorUid:'owner1',targetCollection:'employees',targetId:'staff1',action:'update',at:serverTimestamp()})
    await assertSucceeds(b.commit())
    await assertFails(getDoc(doc(staff,'adminAreas','area1')))
    await assertSucceeds(getDoc(doc(staff,'employees','staff1')))
    await assertFails(setDoc(doc(owner,'customerAccounts','owner1'),{}))
  } finally { await env.cleanup() }
})

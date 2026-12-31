import test from 'node:test'
import assert from 'node:assert/strict'
import { canEnterOrganization as enter, canReadSection as read, canManageOrganization as manage, validRole, validRoleId, PRIMARY_OWNER_UID } from '../src/app/adminAccessPolicy.js'
const ownerUser={uid:PRIMARY_OWNER_UID,email:'owner@example.invalid',emailVerified:true}
const owner={email:ownerUser.email,displayName:'Propietario',status:'active',role:'owner'}
const staffUser={uid:'emp_00000000-0000-4000-8000-000000000001',email:'00000000-0000-4000-8000-000000000002@staff.kyle.invalid',emailVerified:false}
const staff={email:staffUser.email,displayName:'Colaborador',status:'active',role:'sales',employeeId:'00002',mustChangePassword:false,sessionVersion:3}
const role={status:'active',permissions:['areas.read']}
const staffEnter=(e=staff,version=3,provider='custom',u=staffUser)=>enter(u,e,true,'development',provider,1700000011,version)
test('only the pinned verified owner may use the password provider, including before payroll bootstrap',()=>{
  assert.equal(enter(ownerUser,owner,true,'development','password'),true)
  assert.equal(enter(ownerUser,{...owner,employeeId:'00001'},true,'development','password'),true)
  assert.equal(enter(ownerUser,{...owner,employeeId:'00002'},true,'development','password'),false)
  assert.equal(enter({...ownerUser,uid:'fake-owner'},owner,true,'development','password'),false)
  assert.equal(enter(ownerUser,owner,true,'development','custom',1700000011,3),false)
  assert.equal(enter({...ownerUser,emailVerified:false},owner,true,'development','password'),false)
})
test('employee sessions require a custom token, five-digit payroll, completed password and current version',()=>{
  assert.equal(staffEnter(),true)
  for(const e of [{...staff,mustChangePassword:true},{...staff,mustChangePassword:undefined},{...staff,employeeId:'00000'},{...staff,employeeId:'00001'},{...staff,employeeId:'1'},{...staff,employeeId:2},{...staff,status:'suspended'},{...staff,status:'provisioning'},{...staff,sessionVersion:'3'},{...staff,role:'a/b'},{...staff,email:'other@example.invalid'},{...staff,displayName:' '}]) assert.equal(staffEnter(e),false)
  for(const v of [undefined,0,2,4,'3']) assert.equal(enter(staffUser,staff,true,'development','custom',1700000011,v),false)
  assert.equal(staffEnter(staff,3,'password',{...staffUser,emailVerified:true}),false)
  assert.equal(staffEnter(staff,3,'google.com'),false)
  assert.equal(enter(staffUser,staff,false,'development','custom',1700000011,3),false)
  assert.equal(enter(staffUser,staff,true,'production','custom',1700000011,3),false)
  assert.equal(enter(staffUser,null,true,'development','custom',1700000011,3),false)
})
test('delegated read remains limited to active role permissions; owner alone manages',()=>{
  assert.equal(read(staff,role,'areas'),true); assert.equal(read(staff,role,'employees'),false); assert.equal(read(staff,{...role,status:'suspended'},'areas'),false)
  assert.equal(read(staff,null,'areas'),false); assert.equal(read(owner,null,'audit'),false); assert.equal(read(owner,null,'unknown'),false)
  assert.equal(manage(owner),true); assert.equal(manage(staff),false); assert.equal(manage({...owner,status:'suspended'}),false)
  assert.equal(validRole({...role,permissions:['owner']}),false); assert.equal(validRoleId('owner'),false); assert.equal(validRoleId('a/b'),false)
  assert.equal(read(staff,{status:'active',permissions:'areas.read'},'areas'),false)
  assert.equal(read({...staff,status:'suspended'},role,'areas'),false)
})
test('owner cutoff is preserved; employee revocation is instead enforced by the monotonic version',()=>{
  const revoked={...owner,sessionRevokedAt:{toMillis:()=>1700000010500}}
  assert.equal(enter(ownerUser,revoked,true,'development','password',1700000010),false)
  assert.equal(enter(ownerUser,revoked,true,'development','password',1700000011),true)
  assert.equal(enter(ownerUser,revoked,true,'development','password'),false)
  assert.equal(enter(ownerUser,{...owner,sessionRevokedAt:null},true,'development','password',1700000011),false)
  assert.equal(staffEnter({...staff,sessionVersion:4},3),false)
  assert.equal(staffEnter({...staff,sessionVersion:4},4),true)
})

import test from 'node:test'
import assert from 'node:assert/strict'
import { canEnterOrganization as enter, canReadSection as read, canManageOrganization as manage, validRole, validRoleId } from '../src/app/adminAccessPolicy.js'
const user = { email:'test@example.invalid', emailVerified:true }
const owner = { email:user.email, displayName:'Test', status:'active', role:'owner' }
const staff = { ...owner, role:'sales' }
const role = { status:'active', permissions:['areas.read'] }
test('organization access requires server, DEV, verified password identity', () => {
  assert.equal(enter(user,owner,true,'development','password'),true)
  assert.equal(enter(user,staff,true,'development','password'),true)
  for (const args of [[user,null,true,'development','password'],[user,{...owner,status:'suspended'},true,'development','password'],[user,owner,false,'development','password'],[user,owner,true,'production','password'],[user,owner,true,'development','google.com'],[{...user,emailVerified:false},owner,true,'development','password'],[user,{...owner,email:'different'},true,'development','password']]) assert.equal(enter(...args),false)
})
test('delegated read is limited to active role permissions; owner alone manages', () => {
  assert.equal(read(staff,role,'areas'),true); assert.equal(read(staff,role,'employees'),false); assert.equal(read(staff,{...role,status:'suspended'},'areas'),false)
  assert.equal(read(staff,null,'areas'),false); assert.equal(read(owner,null,'audit'),false); assert.equal(read(owner,null,'unknown'),false)
  assert.equal(manage(owner),true); assert.equal(manage(staff),false); assert.equal(manage({...owner,status:'suspended'}),false)
  assert.equal(validRole({...role,permissions:['owner']}),false); assert.equal(validRoleId('owner'),false); assert.equal(validRoleId('a/b'),false)
})
test('malformed employee and role cannot enter or grant access', () => {
  assert.equal(enter(user,{...owner,displayName:' '},true,'development','password'),false)
  assert.equal(enter(user,{...owner,role:'a/b'},true,'development','password'),false)
  assert.equal(read(staff,{status:'active',permissions:'areas.read'},'areas'),false)
  assert.equal(read({...staff,status:'suspended'},role,'areas'),false)
})

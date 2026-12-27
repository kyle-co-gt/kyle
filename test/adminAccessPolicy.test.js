import test from 'node:test'
import assert from 'node:assert/strict'
import { canViewAdminFoundation as allowed } from '../src/app/adminAccessPolicy.js'
const user = { email:'staff@example.com', emailVerified:true }
const employee = { email:user.email, status:'active', role:'owner', displayName:'Staff' }
test('DEV verified owner with server document may view diagnostic', () => assert.equal(allowed(user,employee,true,'development'),true))
test('customer, suspended, unknown role, mismatched email, unverified, cache and PROD denied', () => {
  for (const [u,e,s,env] of [[user,undefined,true,'development'],[user,{...employee,status:'suspended'},true,'development'],[user,{...employee,role:'sales'},true,'development'],[user,{...employee,email:'other@example.com'},true,'development'],[{...user,emailVerified:false},employee,true,'development'],[user,employee,false,'development'],[user,employee,true,'production']]) assert.equal(allowed(u,e,s,env),false)
})

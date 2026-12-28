import test from 'node:test'
import assert from 'node:assert/strict'
import { filterOrganization, visiblePermissions, mergeVisiblePermissions } from '../src/app/adminOrganizationView.js'
import { sections, canReadSection, validRole } from '../src/app/adminAccessPolicy.js'
const rows = [{id:'a',name:'Producción textil',status:'active'},{id:'b',name:'Producción externa',status:'suspended'},{id:'c',name:'Comercial',status:'active'}]
const fields = row => [row.name,row.status]
test('search combines words, accents, case and state without changing original records', () => {
  assert.deepEqual(filterOrganization(rows,'TEXTIL produccion','active',fields).map(r=>r.id),['a'])
  assert.deepEqual(filterOrganization(rows,'producción','suspended',fields).map(r=>r.id),['b'])
  assert.deepEqual(filterOrganization(rows,'','',fields),rows)
  assert.deepEqual(filterOrganization(rows,'unknown','',fields),[])
})
test('audit route is removed from UI but historical role permission remains valid and is preserved', () => {
  assert.equal(sections.some(s=>s.key==='audit'),false)
  assert.equal(Object.hasOwn(visiblePermissions,'audit.read'),false)
  assert.equal(canReadSection({status:'active',role:'owner'},null,'audit'),false)
  assert.equal(validRole({status:'active',permissions:['audit.read']}),true)
  assert.deepEqual(mergeVisiblePermissions(['audit.read','areas.read'],['teams.read']),['audit.read','teams.read'])
  assert.deepEqual(mergeVisiblePermissions([],['audit.read','roles.read','roles.read','invalid']),['roles.read'])
})

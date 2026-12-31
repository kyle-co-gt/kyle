import test from 'node:test'
import assert from 'node:assert/strict'
import { __test } from '../src/index.js'

test('IDs generated always fit five digits', () => {
  for (let i=0;i<10000;i++) {
    const id=String(__test.secureRandomInt(100000)).padStart(5,'0')
    assert.match(id,/^[0-9]{5}$/)
  }
})
test('commercial fields reject unknown keys and missing required fields', () => {
  assert.throws(()=>__test.normalize({businessName:'Dropzone', extra:'x'},['businessName']))
  assert.throws(()=>__test.normalize({},['businessName']))
  assert.deepEqual(__test.normalize({businessName:' Dropzone '},['businessName']),{businessName:'Dropzone'})
})
test('profile verification rejects missing profile', async () => {
  const original=globalThis.fetch
  globalThis.fetch=async()=>new Response('',{status:404})
  try {assert.equal(await __test.firestoreProfileGet('token','uid','POD'),null)}
  finally {globalThis.fetch=original}
})
test('Firestore 400 invalid argument is not mistaken for a duplicate', async () => {
  const original=globalThis.fetch
  globalThis.fetch=async()=>new Response(JSON.stringify({error:{status:'INVALID_ARGUMENT'}}),{status:400,headers:{'content-type':'application/json'}})
  try {await assert.rejects(__test.firestoreCreate({},'token','uid','00001','POD',{firstName:'A'},{businessName:'B'}),/rechazó la escritura/)}
  finally {globalThis.fetch=original}
})

test('only verified non-anonymous customers are accepted', () => {
  const valid = {
    sub: 'firebase-uid-test',
    email: 'cliente@example.com',
    email_verified: true,
    firebase: { sign_in_provider: 'password' }
  }

  assert.equal(__test.isVerifiedCustomer(valid), true)

  assert.equal(
    __test.isVerifiedCustomer({...valid, email_verified: false}),
    false
  )

  assert.equal(
    __test.isVerifiedCustomer({...valid, email_verified: undefined}),
    false
  )

  assert.equal(
    __test.isVerifiedCustomer({
      ...valid,
      firebase: {sign_in_provider: 'anonymous'}
    }),
    false
  )

  assert.equal(
    __test.isVerifiedCustomer({...valid, email: ''}),
    false
  )
})

test('registration rate limit handles allowed, blocked and unavailable requests', async () => {
  const uid = 'firebase-uid-test'
  let receivedKey

  const allowed = await __test.checkRegistrationRateLimit({
    REGISTER_RATE_LIMIT: {
      limit: async ({key}) => {
        receivedKey = key
        return {success: true}
      }
    }
  }, uid)

  assert.equal(allowed, null)
  assert.equal(receivedKey, uid)

  const blocked = await __test.checkRegistrationRateLimit({
    REGISTER_RATE_LIMIT: {
      limit: async () => ({success: false})
    }
  }, uid)

  assert.equal(blocked.status, 429)
  assert.match((await blocked.json()).error, /Demasiadas solicitudes/)

  const originalError = console.error
  console.error = () => {}

  try {
    const unavailable = await __test.checkRegistrationRateLimit({
      REGISTER_RATE_LIMIT: {
        limit: async () => { throw new Error('Rate limiter unavailable') }
      }
    }, uid)

    assert.equal(unavailable.status, 503)
    assert.match((await unavailable.json()).error, /temporalmente no disponible/)
  } finally {
    console.error = originalError
  }
})
test('employee lookup denies all existing identities and fails closed on service errors', async () => {
  const original = globalThis.fetch
  try {
    for (const status of [200,404,403,503]) {
      globalThis.fetch = async () => new Response('',{status})
      if (status === 200 || status === 404) assert.equal(await __test.employeeExists('token','uid'),status === 200)
      else await assert.rejects(__test.employeeExists('token','uid'))
    }
  } finally { globalThis.fetch = original }
})

test('reserved employee namespace cannot activate commercial identity even with a verified token', () => {
  const claims = {sub:'firebase-uid-test',email:'customer@example.com',email_verified:true,firebase:{sign_in_provider:'password'}}
  assert.equal(__test.isVerifiedCustomer({...claims,sub:'emp_00000000-0000-4000-8000-000000000001'}),false)
  assert.equal(__test.isVerifiedCustomer({...claims,email:'random@STAFF.KYLE.INVALID'}),false)
  assert.equal(__test.isVerifiedCustomer(claims),true)
})

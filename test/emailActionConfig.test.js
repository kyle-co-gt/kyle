import test from 'node:test'
import assert from 'node:assert/strict'
import { parseEmailAction, isEmailActionRoute } from '../src/app/emailActionConfig.js'
const key = 'dev-test-key'
const query = (mode) => `?mode=${mode}&oobCode=example&apiKey=${key}`
for (const [mode, operation] of Object.entries({verifyEmail:'VERIFY_EMAIL',resetPassword:'PASSWORD_RESET',recoverEmail:'RECOVER_EMAIL',verifyAndChangeEmail:'VERIFY_AND_CHANGE_EMAIL'})) {
  test(`accepts ${mode}`, () => assert.deepEqual(parseEmailAction(query(mode), key), {mode, code:'example', operation}))
}
test('rejects malformed, ambiguous and cross-project links', () => {
  for (const search of ['',query('signIn'),query('resetPassword')+'&oobCode=other',query('verifyEmail')+'&mode=resetPassword',query('verifyEmail')+'&apiKey=other',query('verifyEmail').replace(key,'prod'),'?mode=verifyEmail&oobCode=example']) assert.equal(parseEmailAction(search,key),null)
})
test('ignores arbitrary continueUrl', () => assert.deepEqual(parseEmailAction(query('verifyEmail')+'&continueUrl=https://evil.example',key),parseEmailAction(query('verifyEmail'),key)))
test('matches only dedicated routes', () => {assert.equal(isEmailActionRoute('/auth/action'),true);assert.equal(isEmailActionRoute('/verificar'),true);assert.equal(isEmailActionRoute('/login'),false)})

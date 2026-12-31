import test from 'node:test'
import assert from 'node:assert/strict'
import { isRecentOwnerAuthentication, withOwnerConfirmation } from '../src/app/adminConfirmation.js'
const expired=()=>Object.assign(new Error('Confirmar'),{code:'OWNER_REAUTH_REQUIRED'})
test('REV06 client freshness uses auth_time and 30 minutes',()=>{
  const now=1700000000000
  assert.equal(isRecentOwnerAuthentication(1700000000,now+1800000),true)
  assert.equal(isRecentOwnerAuthentication(1700000000,now+1800001),false)
  assert.equal(isRecentOwnerAuthentication(undefined,now),false)
  assert.equal(isRecentOwnerAuthentication(1700000031,now),false)
})
test('REV06 explicit rejection prompts once and retries the exact operation; ordinary success does not prompt',async()=>{
  const data=Object.freeze({requestId:'same',role:'reader'}), seen=[];let confirmations=0
  const confirm=async()=>{confirmations++;return true}
  assert.equal(await withOwnerConfirmation(async()=>42,confirm),42);assert.equal(confirmations,0)
  const operation=async()=>{seen.push(data);if(seen.length===1)throw expired();return 'ok'}
  assert.equal(await withOwnerConfirmation(operation,confirm),'ok');assert.equal(confirmations,1);assert.equal(seen.length,2);assert.equal(seen[0],seen[1])
})
test('REV06 cancellation, navigation, or uncertain network failures never replay an operation',async()=>{
  let attempts=0, prompts=0,current=true
  const operation=async()=>{attempts++;throw expired()}
  await assert.rejects(withOwnerConfirmation(operation,async()=>false),/cancelada/);assert.equal(attempts,1)
  await assert.rejects(withOwnerConfirmation(operation,async()=>{current=false;return true},{stillCurrent:()=>current}),/cancelada/);assert.equal(attempts,2)
  await assert.rejects(withOwnerConfirmation(async()=>{throw Error('503')},async()=>{prompts++;return true}),/503/);assert.equal(prompts,0)
  await assert.rejects(withOwnerConfirmation(operation,async()=>{prompts++;return true}),/Confirmar/);assert.equal(attempts,4);assert.equal(prompts,1)
})
test('REV06 role write can require confirmation before the first request',async()=>{
  const order=[]
  assert.equal(await withOwnerConfirmation(async()=>{order.push('write');return true},async()=>{order.push('confirm');return true},{requiresConfirmation:async()=>true}),true)
  assert.deepEqual(order,['confirm','write'])
})

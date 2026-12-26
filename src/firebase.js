
import { initializeApp } from 'firebase/app'
import { getAuth } from 'firebase/auth'
import { getFirestore } from 'firebase/firestore'

const DEV_PROJECT_ID = 'kyle-dev-c7f69'
const PROD_PROJECT_ID = 'kyle-prod-3e36c'

const appEnvironment = import.meta.env.VITE_APP_ENV

const firebaseConfig = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY,
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN,
  projectId: import.meta.env.VITE_FIREBASE_PROJECT_ID,
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET,
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID,
  appId: import.meta.env.VITE_FIREBASE_APP_ID,
}

const requiredFields = [
  'apiKey',
  'authDomain',
  'projectId',
  'messagingSenderId',
  'appId',
]

for (const field of requiredFields) {
  if (!firebaseConfig[field]) {
    throw new Error(
      `[KYLE] Firebase configuration missing: ${field}`
    )
  }
}

if (!['development', 'production'].includes(appEnvironment)) {
  throw new Error(
    '[KYLE] VITE_APP_ENV must be development or production.'
  )
}

const expectedProjectId =
  appEnvironment === 'production'
    ? PROD_PROJECT_ID
    : DEV_PROJECT_ID

if (firebaseConfig.projectId !== expectedProjectId) {
  throw new Error(
    `[KYLE] Firebase project mismatch. Expected ${expectedProjectId}.`
  )
}

if (
  import.meta.env.DEV &&
  firebaseConfig.projectId === PROD_PROJECT_ID
) {
  throw new Error(
    '[KYLE] Local Vite development cannot connect to Firebase PROD.'
  )
}

const firebaseApp = initializeApp(firebaseConfig)

const auth = getAuth(firebaseApp)
const db = getFirestore(firebaseApp)

export {
  firebaseApp,
  auth,
  db,
  appEnvironment,
  firebaseConfig,
}

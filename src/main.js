
import {
  firebaseApp,
  auth,
  db,
  appEnvironment,
  firebaseConfig,
} from './firebase.js'

const app = document.querySelector('#app')

const diagnostics = [
  ['Aplicación', 'KYLE'],
  ['Entorno', appEnvironment.toUpperCase()],
  ['Firebase Project', firebaseConfig.projectId],
  ['Firebase App', firebaseApp.name],
  ['Authentication', auth ? 'SDK inicializado' : 'No disponible'],
  ['Firestore', db ? 'SDK inicializado' : 'No disponible'],
]

app.innerHTML = `
  <main style="
    max-width: 680px;
    margin: 64px auto;
    padding: 32px;
    font-family: system-ui, sans-serif;
    color: #171717;
    background: #ffffff;
    border-radius: 16px;
  ">
    <p style="font-size: 12px; letter-spacing: 3px;">
      KYLE / SYSTEM
    </p>

    <h1 style="font-size: 36px; margin-bottom: 8px;">
      KYLE
    </h1>

    <p style="color: #666; margin-bottom: 32px;">
      Diagnóstico inicial de infraestructura
    </p>

    <div id="diagnostics"></div>

    <p style="
      margin-top: 32px;
      font-size: 13px;
      color: #666;
    ">
      Esta pantalla comprueba la inicialización del SDK.
      No realiza operaciones de lectura o escritura
      en Firestore ni autentica usuarios.
    </p>
  </main>
`

const container = document.querySelector('#diagnostics')

for (const [label, value] of diagnostics) {
  const row = document.createElement('div')

  row.style.cssText = `
    display: flex;
    justify-content: space-between;
    gap: 16px;
    padding: 14px 0;
    border-bottom: 1px solid #e5e5e5;
    font-size: 14px;
  `

  const labelElement = document.createElement('span')
  labelElement.textContent = label

  const valueElement = document.createElement('strong')
  valueElement.textContent = value

  row.append(labelElement, valueElement)
  container.append(row)
}

// Test helper for tests/e2e-sync.sh: the browser and the administrator of the end-to-end test (the HTTP steps of a real
// login with the fake accounts of the server fixture). Usage: node helper.mjs <command> [arguments]; one line of JSON out.
//   login <email> <device name> <token file> <device file>   create the user if needed, register a device, log in;
//                                                            write the access token (mode 0600) and the device id
//   revoke <device id>                                       revoke a device as the administrator
//   registry                                                 the manager's registry answer (GET /api/manager/knowledge/registry)
//   describe <token file> <system id>                        a device's download of one system's description
// Environment: E2E_BASE_URL, E2E_ADMIN_TOTP_FILE, E2E_WORK (a directory for the TOTP secrets of the test users).
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { ADMIN_EMAIL, ADMIN_PASSWORD } from '../../../partnerit-server/tests/lib/fake.mjs'
import { makeClient } from '../../../partnerit-server/tests/lib/client.mjs'

const B = process.env.E2E_BASE_URL
const WORK = process.env.E2E_WORK
const client = makeClient(B)
const adminJar = () => client.signIn(ADMIN_EMAIL, ADMIN_PASSWORD, readFileSync(process.env.E2E_ADMIN_TOTP_FILE, 'utf8').trim())

async function login(email, deviceName, tokenFile, deviceFile) {
  const secretFile = `${WORK}/${email}.totp`
  if (!existsSync(secretFile)) {
    const user = await client.createUser(await adminJar(), email, ['operator'])
    writeFileSync(secretFile, user.secret + '\n', { mode: 0o600 })
  }
  const secret = readFileSync(secretFile, 'utf8').trim()
  const deviceId = await client.registerDevice(deviceName)
  const tokens = await client.login({ deviceId, email, secret })
  writeFileSync(tokenFile, tokens.access_token + '\n', { mode: 0o600 })
  writeFileSync(deviceFile, deviceId + '\n')
  return { device_id: deviceId }
}

const [command, ...args] = process.argv.slice(2)
let result
switch (command) {
  case 'login': result = await login(args[0], args[1], args[2], args[3]); break
  case 'revoke': { const res = await client.http('POST', `/api/admin/devices/${args[0]}/revoke`, { jar: await adminJar(), ip: '10.0.0.1', json: {} }); result = { status: res.status }; break }
  case 'registry': result = (await client.http('GET', '/api/manager/knowledge/registry?limit=200', { jar: await adminJar(), ip: '10.0.0.1' })).data; break
  case 'describe': result = (await client.http('GET', `/api/sync/registry/systems/${args[1]}`, { headers: { authorization: `Bearer ${readFileSync(args[0], 'utf8').trim()}` } })).data; break
  default: console.error(`unknown command ${command}`); process.exit(2)
}
console.log(JSON.stringify(result))

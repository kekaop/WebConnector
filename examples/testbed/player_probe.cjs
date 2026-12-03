const readline = require('node:readline')
const minecraft = require('minecraft-protocol')

const [port, version] = process.argv.slice(2)
const clients = new Map()
const input = readline.createInterface({ input: process.stdin })

function send(event, name, message) {
  process.stdout.write(JSON.stringify({ event, name, message }) + '\n')
}

input.on('line', line => {
  const { command, name } = JSON.parse(line)
  if (command === 'quit') {
    clients.get(name)?.end('Test disconnect')
    return
  }
  const client = minecraft.createClient({
    host: '127.0.0.1', port: Number(port), username: name, version, auth: 'offline', hideErrors: true
  })
  clients.set(name, client)
  client.once('login', () => send('joined', name))
  client.on('position', packet => {
    if (packet.teleportId !== undefined) client.write('teleport_confirm', { teleportId: packet.teleportId })
  })
  client.on('kicked', reason => send('kicked', name, String(reason)))
  client.on('error', error => send('error', name, error.message))
  client.once('end', reason => {
    clients.delete(name)
    send('left', name, reason)
  })
})
input.on('close', () => {
  for (const client of clients.values()) client.end('Test complete')
})

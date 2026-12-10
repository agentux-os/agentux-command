import { readdir, readFile } from 'node:fs/promises';

const files = await readdir(new URL('../deploy/quadlet/', import.meta.url));
const expected = [
  'agentux-command-postgres.container',
  'agentux-command-nats.container',
  'agentux-command.container',
  'agentux-command-postgres.volume',
  'agentux-command-nats.volume',
  'agentux-command.network'
];
for (const file of expected) if (!files.includes(file)) throw new Error(`missing Quadlet: ${file}`);
// Command keeps nothing in object storage: S3 is optional, outside the bundle
// (an off-host backup destination, deploy/README.md, Backups).
for (const file of files) if (!expected.includes(file)) throw new Error(`unexpected Quadlet: ${file}`);
const content = await Promise.all(expected.map((file) => readFile(new URL(`../deploy/quadlet/${file}`, import.meta.url), 'utf8')));
const text = content.join('\n');
for (const marker of ['HealthCmd=', 'Restart=on-failure', 'Volume=', 'EnvironmentFile=/var/lib/agentux/command/command.env']) {
  if (!text.includes(marker)) throw new Error(`bundle missing ${marker}`);
}
if (text.includes('PASSWORD=') || text.includes('SECRET=')) throw new Error('secret value embedded in Quadlet');
// Containers resolve each other by name only on a shared network.
for (const file of expected.filter((f) => f.endsWith('.container'))) {
  const unit = content[expected.indexOf(file)];
  if (!unit.includes('Network=agentux-command.network')) throw new Error(`${file} is not on agentux-command.network`);
}
const command = content[expected.indexOf('agentux-command.container')];
if (!command.includes('/livez') || !command.includes('HealthOnFailure=kill')) throw new Error('Command must be restarted on liveness, not readiness');
if (/^Requires=.*nats/m.test(command)) throw new Error('Command must not require NATS');
// The host's egress rules (deploy/scripts/egress.sh) filter Command by its
// fixed address, inside the network's fixed range.
const network = content[expected.indexOf('agentux-command.network')];
const egress = await readFile(new URL('../deploy/scripts/egress.sh', import.meta.url), 'utf8');
const ip = command.match(/^IP=(.+)$/m)?.[1];
const subnet = network.match(/^Subnet=(.+)$/m)?.[1];
if (!ip || !subnet) throw new Error('Command needs a fixed IP= on a network with a fixed Subnet=');
if (!egress.includes(`COMMAND_IP:-${ip}}`) || !egress.includes(`COMMAND_SUBNET:-${subnet}}`)) {
  throw new Error(`egress.sh must default to Command's address ${ip} in ${subnet}`);
}
console.log(`validated ${expected.length} Quadlet units and persistent dependency policy`);

export const environments = {
  local: 'Physical device',
  vm: 'Virtual machine',
  ec2: 'AWS EC2',
};

const hosts = Object.keys(environments);
export const platforms = {
  windows: { name: 'Windows workstation', hosts, profile: 'kiosk' },
  'windows-server': { name: 'Windows Server', hosts, profile: 'network' },
  macos: { name: 'macOS', hosts, profile: 'chrome' },
  linux: { name: 'Linux', hosts, profile: 'chrome' },
  docker: { name: 'Docker container', hosts, profile: 'compose' },
  ios: { name: 'iOS / iPadOS', hosts: ['local'], profile: 'network' },
  android: { name: 'Android', hosts: ['local'], profile: 'network' },
};

// Records saved before platform selection was introduced are Windows kiosks.
export const platformOf = (device) =>
  Object.hasOwn(device, 'platform') ? device.platform : 'windows';

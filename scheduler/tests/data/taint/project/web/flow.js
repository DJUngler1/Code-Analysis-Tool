const { exec } = require('child_process');
const yaml = require('js-yaml');
function run() {
  const p = new URLSearchParams(location.search);
  const cmd = p.get('cmd');
  exec(cmd);
  yaml.load(p.get('doc'));
}

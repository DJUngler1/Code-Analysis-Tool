const express = require('express');
const { exec } = require('child_process');
const cp = require('child_process');
import fs from 'fs';
import * as pathlib from 'path';
import { query as q } from './db';
const app = express();
app.get('/', (req, res) => {
  exec('ls ' + req.query.name);
  cp.execSync(req.query.name);
  fs.readFileSync(pathlib.join('/tmp', req.query.f));
  res.send(req.query.name);
  eval(req.body.code);
  document.write(x);
  q(req.query.x);
  const client = new pg.Client();
  client.query('SELECT ' + req.query.id);
});
let a = mod.f(), b = 3;
var c = new Foo();
function g(x, y) { return x.trim(); }
const h = async (z) => z.k();

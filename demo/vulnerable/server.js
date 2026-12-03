'use strict';
// Minimal stand-in service.
//
// The pinned ejs version in package.json is the point of this fixture: 3.1.6
// carries CVE-2022-29078 (CRITICAL), which the pipeline's Trivy gate must catch
// before the image is pushed.
const http = require('node:http');
const ejs = require('ejs');

const port = process.env.PORT || 8080;

const server = http.createServer((req, res) => {
  res.setHeader('content-type', 'text/html');
  if (req.url === '/healthz') {
    res.end('ok');
    return;
  }
  res.end(ejs.render('<h1>payments</h1><p><%= greeting %></p>', { greeting: 'hello' }));
});

server.listen(port, () => console.log(`listening on ${port}`));

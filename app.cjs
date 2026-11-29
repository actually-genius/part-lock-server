// cPanel / Phusion Passenger / LiteSpeed lsnode CommonJS entrypoint
if (!process.env.WS_PORT) {
  process.env.WS_PORT = '45931';
}

import('./server.js')
  .then(({ startServer }) => {
    startServer();
  })
  .catch((err) => {
    console.error('Failed to start PartLock Server:', err);
    process.exit(1);
  });

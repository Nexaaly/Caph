# Write your Caphfile

The Caphfile tells Caph which websites to serve and where their apps or
files are. It is a plain text file. A server installation normally keeps it
at `/etc/caph/Caphfile`; choose another file with `--config`.

## One app with automatic HTTPS

```caphfile
{
    email ops@example.com
    certificateAuthority letsEncrypt
}

example.com {
    compress
    reverseProxy localhost:9000
}
```

Replace the domain, email and app port with yours. Your app must already be
running. Point the domain at the server and allow TCP ports 80 and 443,
plus UDP 443 for HTTP/3. Caph obtains and renews the certificate and
redirects HTTP visitors to HTTPS.

The optional first block contains settings for the whole server. Each named
block below it describes a website. Without `certificateAuthority`, Caph
uses Let's Encrypt. `letsEncryptStaging` is for certificate testing; its
certificates produce browser warnings. Use `letsEncrypt` for public websites.

The ready-to-edit [production example](../examples/production.Caphfile) uses
this layout. Your app runs separately from Caph.

## Test locally before using a domain

```caphfile
:8080 {
    reverseProxy localhost:9000
}
```

Start it with `caph run --config ./Caphfile`, then visit
`http://localhost:8080`. The `:8080` address accepts every hostname on that
port. Listeners bind all network interfaces; an IP in a site name does not
restrict the listener to that interface. Use your firewall for private ports.

## More than one website

```caphfile
example.com {
    serveFiles /srv/example
}

app.example.com {
    reverseProxy localhost:9000
}
```

Caph chooses the website using the request's hostname. `serveFiles`
names the folder containing your website files. The service user needs
permission to read that folder and its files.

## Route an API and serve the other files

```caphfile
example.com {
    compress
    reverseProxy /api/* localhost:9000
    serveFiles /srv/example
}
```

Requests under `/api/` go to the app. Other requests use the files. Put
specific routes first: the first matching handler answers the request.
`compress` applies to the whole website and chooses a format the browser
supports. Small or already compressed responses can be left as they are.

## Share requests between apps

```caphfile
example.com {
    reverseProxy localhost:9000, localhost:9001 {
        loadBalance leastBusy
        healthCheck /health
    }
}
```

Both apps must be running and answer `/health` successfully. Caph
prefers an app with less work and detects failing apps. Without
`loadBalance`, the apps take turns. Omit `healthCheck` if your app has no
health endpoint.

## Useful server settings

```caphfile
{
    email ops@example.com
    accessLog on
    adminSocket /run/caph/admin.sock
    storage /var/lib/caph
    maxConnections auto
    maxConnectionsPerClient 512
    timeouts {
        readHeader 10s
        idle 60s
        bodyIdle 60s
        shutdownGrace 30s
    }
}

example.com {
    reverseProxy localhost:9000
}
```

These show the ordinary defaults. `storage` holds certificate state and the
running marker; the service installation creates the directory.
`adminSocket` is the local control socket for status and reload requests.
`accessLog` writes a JSON line for each request.

`maxConnections` limits all clients together; `auto` uses the open-file
limit. It does not measure your available RAM. `maxConnectionsPerClient`
limits one IPv4 address or IPv6 /64. Many visitors behind an office or
mobile network can share an address. Choose limits from your app capacity
and measured server resource use. The [full reference](caphfile.md#connection-caps)
explains the counters and defaults.

## Keep larger configurations in separate files

```caphfile
{
    email ops@example.com
}

import /etc/caph/sites/*.caph
```

Each imported file can contain a website block. Keep the global settings
at the beginning of the main Caphfile. Environment values can be written
as `{$NAME}` or `{$NAME:default}`; a missing value without a default is an
error. Quoted messages and paths stay together. A `#` starts a comment.

## Apply a change

```sh
sudo caph check --config /etc/caph/Caphfile
sudo caph reload --config /etc/caph/Caphfile
sudo caph status --config /etc/caph/Caphfile
```

Fix any errors from `check` first. A failed reload keeps the working
configuration serving. `status` shows whether the files on disk match the
running configuration. `check --offline` skips advisory DNS lookups; use a
normal check when preparing a public domain.

For every option, including TLS files, headers, caching, upstream TLS,
wildcards and alerts, use the [Caphfile reference](caphfile.md).

# Use Caph

Caph can put your app on the web, serve a folder of website files, or
share traffic between several copies of your app. It handles HTTPS for you.

You choose what each website should do in a text file called **Caphfile**.

## Install the program

Use a Linux binary built for your server. From this project folder, build
one for the same machine with:

```sh
tools/gate.sh
cargo build --release -p caph
sudo install -m 755 target/release/caph /usr/local/bin/caph
caph version
caph completion install
```

The last command enables Tab completion for your own Bash account. Ordinary
interactive commands also set it up automatically; open a new terminal to
use it. See [Bash completion](bash-completion.md) for details.

For an ARM64 server, the [installation guide](../deploy/README.md) gives the
cross-build and service steps.

## Send visitors to your app

If your app is running on port 9000 on this server, your Caphfile can be:

```caphfile
example.com {
    reverseProxy localhost:9000
}
```

Read it as: **when someone visits example.com, send their request to my app
on port 9000.** This is called a reverse proxy.

Replace `example.com` with your domain and `9000` with your app's port.
The app must already be running. `localhost` means this same server.

Point the domain's DNS records at the server. Allow incoming TCP ports 80
and 443, and UDP port 443 for HTTP/3. Caph obtains and renews the HTTPS
certificate and redirects visitors from HTTP to HTTPS.

With Caph installed, check the file and start it:

```sh
caph check --config ./Caphfile
sudo caph run --config ./Caphfile
```

The second command runs in your terminal. For a server that starts again
after a reboot, follow the [service installation guide](../deploy/README.md).

## Try it without a domain

For an app already running on port 9000:

```sh
caph reverseProxy --listen 8080 --to localhost:9000
```

Visit `http://localhost:8080`. Port 8080 receives the visitor's request;
port 9000 is where your app receives it from Caph.

You can do the same with a Caphfile:

```caphfile
:8080 {
    reverseProxy localhost:9000
}
```

The colon means a port without a particular website name. These listeners
accept connections on every network interface, so other machines can reach
the port if your firewall allows it.

## Share traffic between two apps

```caphfile
example.com {
    reverseProxy localhost:9000, localhost:9001
}
```

The apps take turns receiving requests. Put a comma between app addresses.
Each app must be running on its own port. Spaces after commas are optional.

To choose the app with fewer requests in progress and check that both apps
are working:

```caphfile
example.com {
    reverseProxy localhost:9000, localhost:9001 {
        loadBalance leastBusy
        healthCheck /health
    }
}
```

Both apps should answer `/health` successfully. If an app fails its checks,
Caph normally sends traffic to the healthy app. If every app is marked
unhealthy, it tries them rather than refusing all requests immediately.

Common choices for `loadBalance`:

| Name | What it does |
| --- | --- |
| `roundRobin` | Let the apps take turns. This is the default. |
| `leastBusy` | Choose the app with fewer requests in progress. |
| `adaptive` | Prefer apps that respond quickly and have less work. |

## Serve a folder of website files

```caphfile
example.com {
    serveFiles /srv/my-website
}
```

Put `index.html`, your CSS, images and other website files in
`/srv/my-website`. Caph serves them itself; you do not need a separate app.

This folder is sometimes called the **website root**. `serveFiles` supplies
the root folder directly, so you do not need a separate `root` instruction.
It is not the Linux root user. The service user needs permission to read
the folder and its files. Use a full folder path starting with `/`.

## Use an app for the API and files for the website

```caphfile
example.com {
    compress

    reverseProxy /api/* localhost:9000
    serveFiles /srv/my-website
}
```

URLs starting with `/api/` go to your app. Other URLs look for website files.
Put the more specific rule first: Caph reads the rules from top to bottom
and uses the first one that matches.

`compress` makes suitable responses smaller before sending them. It chooses
a format the visitor's browser understands. It applies to the whole website,
so its position among the rules does not change which rule answers a request.

## Send a simple message

```caphfile
:8080 {
    reply "Hello from Caph"
}
```

Visit `http://localhost:8080` to see the message. Quotes keep words together.
For an error page you can include a status code:

```caphfile
example.com {
    reply /private/* 403 "This page is private"
    serveFiles /srv/my-website
}
```

This blocks those paths; it is not a login system.

## Change a running website

Edit the Caphfile, check it, then reload the service:

```sh
sudo caph check --config /etc/caph/Caphfile
sudo caph reload --config /etc/caph/Caphfile
sudo caph status --config /etc/caph/Caphfile
```

An invalid change is rejected. The working configuration keeps serving.

## A few writing rules

- Put one instruction on each line.
- Start a website block with `example.com {` and finish with `}` on its own line.
- Use a comma between app addresses: `localhost:9000, localhost:9001`.
- Do not leave a comma after the last app address.
- Put quotes around messages or paths containing spaces.
- Start a comment with `#`.
- Use the spelling shown: `reverseProxy`, `serveFiles`, `healthCheck`.

`caph check` points to the file, line and column of a mistake and suggests
a correction when it recognizes a misspelling.

The [Caphfile reference](caphfile.md) covers all settings. `caph help`
lists the commands.

For complete file layouts, global settings and imports, read
[Write your Caphfile](configuration.md). For service setup, upgrades,
status and logs, use the [installation guide](../deploy/README.md).

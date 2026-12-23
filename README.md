# Portwatch

Scan your own network and see the oprn ports.

![Portwatch](screenshot.png)

# Description

Its a tool use for scan network and check your own network and 
remember the previous scan, so a forgotten test server, a service that started listening after an update, or if you have a port that closed by itself show up as a chnage instead of getting lost in a long list.

It is mean for machines and networks you own or manage: your laptop, your home lab, a Raspberry Pi, a small office. By default it refuses to scan anything outside private address ranges.

## What you need

- Python 3.9 or newer (Windows, Linux, macOS)
- Nothing to install, only the standard library is used

Or download the `portwatch.exe` for windows or use the Linux bulid download both from the Releases page.

## How TO Run Use The terminal:

```
git clone https://github.com/Glitch953/Portwatch.git
cd Portwatch
python main.py scan
```
Run `scan` here the tool will gave you teh addresses of your machine and your
network, and you can pick a number
like that:

```
Which address do you want to scan?

  1) 192.168.1.23       this machine
  2) 192.168.1.0/24     everything on this network
  3) 127.0.0.1          localhost

Pick a number, or type any IP, range or network.
>
```

You can give a ip (target) directly:

```
python main.py scan 192.168.1.10
python main.py scan 192.168.1.0/24 -p 22,80,443
python main.py scan 192.168.1.10-50 -p 1-1024
python main.py scan raspberrypi.local
```

# How TO Run it in kali from the Releases page:

```
chmod +x portwatch-linux
./portwatch-linux scan
```

## Commands

| Command | What it does |
| --- | --- |
| `scan [target]` | scan, save the result and compare it with the previous scan |
| `diff [target]` | compare the last two saved scans of a target (default: the one you scanned last) |
| `history` | list saved scans |

## Options

| Option | What it does |
| --- | --- |
| `-p`, `--ports` | `22,80`, `1-1024`, `top100` or `all` (default: `top100`) |
| `-t`, `--timeout SEC` | how long to wait for each port (default: 1) |
| `-c`, `--concurrency N` | connections at the same time (default: 300) |
| `--allow-public` | allow addresses outside the private ranges |
| `--no-save` | don't save this scan |
| `--fail-on-change` | `scan` exits with 1 if something changed |
| `--json` | machine readable output (`scan`, `diff`) |
| `--db FILE` | where scans are stored |
| `--color auto\|always\|never` | colored output (default: `auto`) |

## Please

Only scan networks you own or have permission to test. Scanning other people's systems can be illegal.

## License

MIT, see LICENSE.md.

## Author

Ahmad Alhalawani

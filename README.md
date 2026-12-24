# Portwatch

Scan your own network and see the oprn ports.

![Portwatch](screenshot.png)

# Description

A tool you can scan the network and see the open ports you can use it in your network or a homelab.

## Usage

- Python 3.9

If you dont to use a terminal you can gor for the Releases page and download the `portwatch.exe` for windows this.
if you in linux you can download the linux bulid and run it.

You can download the `portwatch.exe` for windows or use the Linux bulid download both from the Releases page.

```
git clone https://github.com/Glitch953/Portwatch.git
cd Portwatch
python main.py scan
```

choose number to start:

```
Which address do you want to scan?

  1) 192.168.1.23       this machine
  2) 192.168.1.0/24     everything on this network
  3) 127.0.0.1          localhost

Pick a number, or type any IP, range or network.
>
```

You can put the ip and run it:

```
python main.py scan 192.168.1.10
```

# Kali linux bulid from the Releases page:

```
chmod +x portwatch-linux
./portwatch-linux scan
```

## License

MIT, see LICENSE.md.

## Author

Ahmad Alhalawani

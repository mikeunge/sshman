# SSHMan - SSH connection manager

![Logo](https://github.com/mikeunge/sshman/blob/main/assets/logo.png?raw=true)

> Manage multiple SSH connections with the help of profiles.

## About

SSHMan is a CLI tool that helps you manage multiple ssh server / profiles with ease.

We have all been there, typing ```ssh -i``` and pressing the UP arrow till our fingers hurt to find the right connection string for the server we want to connect to.
And in the worst case we aren't in the directory where our ssh keys are stored.

This tool is here to solve this issue with managed profiles you can simply select and directly connect to the desired server.

## How it works

If you haven't already, create a profile with ```sshman new```, this opens up an interface where you provide all the essential information for the ssh profile to work.

You can than either list all the available profiles with ```sshman list``` or connect directly to the newly created profile with ```sshman connect```.
Profiles are referenced by alias or id. Without one, sshman lets you select the profile.

Host keys are verified against ```~/.ssh/known_hosts```. For unknown hosts sshman shows the fingerprint and asks before it connects.

### Command overview

```bash
sshman list                          # list all profiles (alias: ls)
sshman connect [alias|id]            # connect to a server
sshman new [--no-encrypt]            # create a new profile
sshman update [alias|id]             # update a profile
sshman delete [alias|id]...          # delete profiles (alias: rm)
sshman cp <source> <destination>     # copy a file, remote side: profile:path
sshman export [alias|id]... [--decrypt] [-o file.csv]
sshman import <file.csv>
sshman completion <shell>            # shell completion script
sshman about
```

```bash
sshman cp ./app.log web:/tmp/        # upload
sshman cp web:/var/log/app.log .     # download
```

### Upgrading from 1.x

- The flags (```--list```, ```--connect```, ...) are replaced by the commands above.
- Existing profiles keep working. New credentials use a stronger encryption that sshman 1.x can't read.
- The startup command now runs in your terminal, right before the shell starts.

## Special thanks

- [@atotto](https://gist.github.com/atotto/ba19155295d95c8d75881e145c751372) for this genius gist
- [@donvito](https://gist.github.com/donvito/efb2c643b724cf6ff453da84985281f8) for helping with my lack of knowledge regarding encryption


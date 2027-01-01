# PC Check

A small Windows program that looks at your PC, suggests how to make it smoother, warns about crypto miners and other suspicious activity, and helps you free up space.

It's one `.exe` file with nothing to install. Everything runs on your own PC.

![Find files page, listing the largest files first](docs/find-files.png)

## What it does

| Page | What you get |
| --- | --- |
| **Overview** | Memory, processor and disk use, a security verdict, and the most useful speed suggestions |
| **Security** | Signs of crypto miners, disguised programs, suspicious startup items and switched-off protection |
| **Speed** | Suggestions, what's using your PC, and what starts when you sign in |
| **Clean up** | Clears temporary files, app caches and the Edge and Chrome caches, empties the Recycle Bin, and lists large files you haven't used for months |
| **Find files** | Lists your files once, then searches by name straight from memory. Choose **Whole PC** to include Windows and programs, which takes longer to list. Sort by largest, filter by type and size, and delete |

![Clean up page](docs/clean-up.png)

## What it looks for on the Security page

- Known miner names, and mining settings in the command that started a program
- Connections to ports that mining pools use, and mining addresses looked up recently
- Unsigned programs that keep the processor or graphics chip busy
- Programs that use the name of a Windows program but run from the wrong folder
- Startup items and scheduled tasks that run hidden scripts or start from odd folders
- Antivirus or firewall switched off, and security websites blocked in the hosts file
- Remote control tools such as AnyDesk and TeamViewer

**Watch for 10 minutes** catches programs that only work while you're away.

PC Check looks for known signs. It isn't an antivirus, and a clean result doesn't prove a PC is clean.

## How deleting is kept safe

- Nothing is ticked for you, and every delete asks first.
- Files go to the Recycle Bin. **Delete for good** is a separate button with its own question.
- Files that belong to Windows, installed programs or other people are never deleted.
- Files that belong to an app can only go to the Recycle Bin, with a warning.
- Each file is checked again just before it's deleted. If it has changed since the search, it's kept.
- Links to other folders are never followed.
- Clearing caches skips files that are in use, and temporary files from the last 24 hours.

Cleared caches and temporary files are deleted for good and don't go to the Recycle Bin.

## Privacy

PC Check sends nothing by itself. The only online feature is **Look it up on VirusTotal**, which opens that website with a file's fingerprint (SHA-256) when you click it. The file is not uploaded.

The window is a local page that only answers on `127.0.0.1`, with a new secret key each time. It opens in Microsoft Edge with its own small profile in `%LOCALAPPDATA%\PC Check`, separate from your normal Edge.

## Get it

Each push is built and tested on a Windows machine. Open the **Actions** tab, choose the latest run and download **PC Check** under Artifacts. You need to be signed in to GitHub.

The program isn't signed, so Windows may show "Windows protected your PC". Needs 64-bit Windows 10 or 11.

## Build it yourself

You need [Go](https://go.dev/dl/) 1.26 or newer and [Node.js](https://nodejs.org/) 22.13 or newer.

```
cd ui
npm ci
npm run build
cd ..
go build -ldflags "-H windowsgui" -o "PC Check.exe" .
```

On Linux, `./build.sh` does the same and adds the icon (needs `mingw-w64`).

Run the tests with `go test ./...`. On Windows this includes tests that create, recycle and delete their own sample files in your user folder.

## How it's put together

| File | Purpose |
| --- | --- |
| `rules.go` | Decides what's suspicious and what to suggest. Start here to change a rule |
| `collect_windows.go` | Reads programs, signatures, connections, startup items and settings from Windows |
| `index.go` | The list of files, the search, and the rules for which files are protected |
| `files_windows.go` | Reads folders, deletes files and clears caches |
| `main_windows.go` | The local server and the window |
| `ui/` | The window, built with React and Meta's [Astryx](https://github.com/meta/astryx) design system (Stone theme) |

# Installing ExifTool

This app reads image metadata by running **ExifTool** (by Phil Harvey) as a separate program. You need it installed on your computer; Python does not bundle it.

## Check that it works

Open a terminal and run:

```bash
exiftool -ver
```

You should see a version number. If the command is not found, install ExifTool using one of the options below.

## Windows

1. **Official installer (recommended)**  
   - Download the Windows package from [https://exiftool.org/](https://exiftool.org/).  
   - Unzip it and rename `exiftool(-k).exe` to `exiftool.exe`.  
   - Add the folder that contains `exiftool.exe` to your **PATH**, *or* set the environment variable **`EXIFTOOL_PATH`** to the full path of `exiftool.exe` (for example `C:\Tools\exiftool\exiftool.exe`).

2. **Chocolatey** (if you use it):

   ```powershell
   choco install exiftool
   ```

After installation, close and reopen your terminal, then run `exiftool -ver` again.

## macOS

Using [Homebrew](https://brew.sh/):

```bash
brew install exiftool
```

## Linux

**Debian / Ubuntu:**

```bash
sudo apt update
sudo apt install libimage-exiftool-perl
```

**Fedora:**

```bash
sudo dnf install perl-Image-ExifTool
```

**Arch:**

```bash
sudo pacman -S perl-image-exiftool
```

## Optional: custom path in this app

If `exiftool` is not on your PATH, set **`EXIFTOOL_PATH`** to the full path of the executable before starting Flask, for example:

**Windows (PowerShell):**

```powershell
$env:EXIFTOOL_PATH = "C:\Tools\exiftool\exiftool.exe"
python app.py
```

**macOS / Linux:**

```bash
export EXIFTOOL_PATH="/opt/exiftool/exiftool"
python app.py
```

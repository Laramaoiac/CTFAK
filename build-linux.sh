#!/bin/bash
# Builds the CTFAK command line for Linux, to run with Mono:
#   ./build-linux.sh [OUTPUT_DIR]      then: mono OUTPUT_DIR/CTFAK.exe GAME
# Needs mono (xbuild and libgdiplus), the .NET SDK (its C# compiler, since
# Mono's mcs cannot build this code), curl and unzip.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/build-linux}

packages=(
  7z.NET/1.0.3 Be.Windows.Forms.HexBox/1.6.1 Ionic.Zip/1.9.1.8 Joveler.Compression.ZLib/4.0.0
  Joveler.DynLoader/2.0.0 Joveler.ZLibWrapper/1.3.1 K4os.Compression.LZ4/1.2.10-beta
  System.Buffers/4.5.1 System.Memory/4.5.4 System.Numerics.Vectors/4.5.0
  System.Runtime.CompilerServices.Unsafe/5.0.0 zlib.net/1.0.4.0
)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for p in "${packages[@]}"; do
  id=${p%/*} version=${p#*/}
  dir=$here/packages/$id.$version
  [[ -d $dir ]] && continue
  lower=${id,,}
  # nuget.org drops a zero fourth part from the version.
  [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+\.0$ ]] && nuget=${version%.0} || nuget=$version
  nuget=${nuget,,}
  curl -fsSL -o "$tmp/p.nupkg" "https://api.nuget.org/v3-flatcontainer/$lower/$nuget/$lower.$nuget.nupkg"
  mkdir -p "$dir"
  unzip -q -o "$tmp/p.nupkg" -d "$dir"
done

sdk=$(dotnet --list-sdks | sort -V | tail -n 1)
csc="${sdk#* \[}"
csc="${csc%\]}/${sdk%% *}/Roslyn/bincore/csc.dll"
[[ -f $csc ]] || { echo "Roslyn csc.dll not found: $csc" >&2; exit 1; }
printf '#!/bin/sh\nexec dotnet "%s" "$@"\n' "$csc" > "$tmp/csc"
chmod 755 "$tmp/csc"

rm -rf "$here/CTFAK/bin/Release" "$here/CTFAK/obj/Release"
xbuild /nologo /verbosity:minimal /p:Configuration=Release \
  /p:CscToolPath="$tmp" /p:CscToolExe=csc "$here/CTFAK/CTFAK.csproj"

rm -rf "$out"
mkdir -p "$out"
cp -r "$here/CTFAK/bin/Release/." "$out/"
rm -rf "$out/%(RecursiveDir)%(FileName)%(Extension)"
# The net451 builds of these two only know how to load a library on Windows.
cp "$here/packages/Joveler.DynLoader.2.0.0/lib/netstandard2.0/Joveler.DynLoader.dll" \
   "$here/packages/Joveler.Compression.ZLib.4.0.0/lib/netstandard2.0/Joveler.Compression.ZLib.dll" "$out/"
cp "$here/Dependencies/template.mfa" "$out/"
echo "CTFAK built in $out"

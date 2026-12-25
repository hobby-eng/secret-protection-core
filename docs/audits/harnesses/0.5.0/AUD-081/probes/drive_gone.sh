# drive_gone.sh KIND (folder, fill or file): shows a folder to Wine as a FAT32 drive x: by an image's boot sector, runs the probe and takes the drive away.
# T is a scratch folder, PROGRAM the built drive_gone.exe, WINEPREFIX a prefix made for this.
T=${T:?} PROGRAM=${PROGRAM:?}; D=${WINEPREFIX:?}/dosdevices; kind=$1
[ -e "$D/x:" ] && { echo "x: is taken"; exit 1; }
[ -e $T/fat.img ] || { truncate -s 64M $T/fat.img; mkfs.vfat -F 32 $T/fat.img > /dev/null; }
rm -rf $T/drivex $T/marks; mkdir -p $T/drivex $T/marks; ln -s $T/drivex "$D/x:"; ln -s $T/fat.img "$D/x::"
( for _ in $(seq 400); do [ -e $T/marks/$kind ] && { rm "$D/x:"; touch $T/marks/$kind.gone; break; }; sleep 0.05; done ) &
timeout 40 wine $PROGRAM 'X:\' "Z:${T//\//\\}\\marks\\$kind" $kind 2>&1 | tr -d '\r'
wait; rm -f "$D/x:" "$D/x::"; echo "left on the drive:"; (cd $T/drivex; find . -mindepth 1)

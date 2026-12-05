# rpf9

Rust reader for RPF9 (`9FPR` / `0x52504639`) archives.

## Library

```rust
let data = std::fs::read("common.rpf")?;
let rpf = rpf9::Rpf::parse(&data)?;

for entry in rpf.entries() {
    println!(
        "#{} {:#x} stored {} decoded {:?} type {:?} digest {:?}",
        entry.index, entry.offset, entry.size, entry.decoded_size, entry.type_byte, entry.digest
    );
    let bytes = rpf.read(entry)?;
}

let nested = rpf.entries().iter().find(|e| rpf.is_archive(e));
if let Some(entry) = nested {
    let child = rpf.nested(entry)?;
}
```

Names are stored only as [Jenkins One At A Time (joaat)](https://en.wikipedia.org/wiki/Jenkins_hash_function) hashes and the low 64 bits of MurmurHash3 x64_128.

You can use `Dict` to resolve 32-bit hashes to names. It can accept `hash name` lines and .tsv files from hash databases such as [NotHGM/gta6-hash-database](https://github.com/NotHGM/gta6-hash-database):

```rust
let dict = rpf9::Dict::load("hash-database")?; // directory with .tsv files, but you can load from memory or a single file too
for entry in rpf.entries() {
    println!("{}", rpf.entry_name(entry, Some(&dict)));
}
```

## Examples

```sh
cargo run --example cli -- path/to/common.rpf
cargo run --example cli -- path/to/common.rpf --list --limit 40
cargo run --example cli -- path/to/common.rpf --list --select 1-10 --kind zlib
cargo run --example cli -- path/to/common.rpf --extract out --select 1-10
cargo run --example cli -- path/to/common.rpf --dump @0x81430 > entry.bin
cargo run --example cli -- path/to/common.rpf --hexdump 0 --hex-limit 256
cargo run --example cli -- path/to/common.rpf --text 0
cargo run --example cli -- path/to/common.rpf --json --select 0-2
cargo run --example cli -- path/to/common.rpf --names names.txt --list
cargo run --example cli -- common.rpf --names hashdb --list                 # with a hash db folder
cargo run --example cli -- path/to/common.rpf --copy copy.rpf
cargo run --example tui -- path/to/common.rpf
cargo run --example tui -- path/to/common.rpf --names path/to/hash-database # with a hash db folder
```

## TODO

- [ ] Writing / repacking archives

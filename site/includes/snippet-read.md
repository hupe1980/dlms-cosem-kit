```rust
let link = WrapperTransport::connect("10.0.0.5:4059", 0x10, 1)?;
let provider = RustCryptoProvider::os(KeyRing::default(), 0);
let mut meter: Client<_, _> = Client::connect(link, ClientConfig::default(), provider)?;

println!("{}", meter.read_register(3, ACTIVE_ENERGY_IMPORT_TOTAL)?);

let load = meter.read_profile(LOAD_PROFILE, ProfileRange::Between(from, to))?;
for row in &load.rows {
    println!("{:?} {:?}", row.time, row.values);
}
meter.release()?;
```

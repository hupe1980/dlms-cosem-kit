```rust
let mut link = PushLink::hdlc(&mut storage);
let mut listener = NotificationListener::new(
    RustCryptoProvider::os(KeyRing::default(), 0),
    SingleMeterKeys::new(meter_title, KeyRing::new(guek, gak)),
    SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0),
);

while let Some(apdu) = link.next_apdu(&mut input)? {
    let push = listener.open(apdu, None, &mut plain)?;
    for item in push.notification.items().into_iter().flatten() {
        println!("{} {:?}", item.logical_name, item.value);
    }
}
```

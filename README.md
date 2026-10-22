# qsctl

Send files to Android devices over Quick Share, from within the command line.

```sh
qsctl list-peers            # devices visible on the local network
qsctl send photo.jpg        # choose a device, then send
qsctl send -t AB12 *.pdf    # send to the device with ID AB12
```

## Why devices set to "Contacts" don't accept files

qsctl only sends to devices whose Quick Share visibility is set to
"Everyone". A device set to "Contacts" or "Your devices" turns down the
transfer, and its name shows as "hidden". To send to one, switch it to
"Everyone" for a few minutes (Android offers a 10-minute option).

The protocol itself is open and could be implemented. The problem is that
qsctl can't get access to the Google service the protocol relies on:

- A device set to "Contacts" accepts a sender only if the sender proves it
  belongs to one of the device owner's contacts. Each Google account has
  certificates, which change every few days. Contacts' devices exchange
  certificates through a Google server (`nearbysharing-pa.googleapis.com`),
  so they can recognise each other.
- That server only accepts requests carrying an OAuth token issued to
  Google's own apps, such as Play services on Android or ChromeOS. Google
  doesn't issue such tokens to other apps. You can't get one by signing in
  with your Google account through qsctl.
- There are workarounds, but they all involve qsctl passing itself off as one
  of Google's apps, which breaks Google's terms of service. qsctl doesn't
  implement them, and doesn't plan to unless Google opens up the API.

Other open-source Quick Share clients, such as NearDrop, have the same limit
for the same reason. They also send placeholder data where the certificate
proof would go.

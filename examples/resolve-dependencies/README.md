# Apply a bond and its VLAN from separate files

This example makes `eth1` and `eth2` ports of an active-backup bond named
`bond0` and creates VLAN 100 on it. Use two spare interfaces. Edit the port
names in `bond0.yml` to match your host before running the example.

From this directory, run:

```bash
nmstatectl apply --resolve-dependencies vlan100.yml bond0.yml
nmstatectl show vlan100
```

Check that `vlan100` lists `bond0` as its `base-iface`. You can pass the
files in either order. If `bond0` already exists, you can omit `bond0.yml`
to leave its settings alone.

Without `--resolve-dependencies`, apply the bond first:

```bash
nmstatectl apply bond0.yml vlan100.yml
```

This commits the bond separately. If the VLAN fails, the bond remains.

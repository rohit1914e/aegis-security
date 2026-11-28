import { describe, expect, it } from "vitest";
import { checkAddress, isPublicAddress } from "@/lib/net/ip-policy";

describe("checkAddress: IPv4", () => {
  it.each([
    ["0.0.0.0", "this network"],
    ["10.0.0.1", "private"],
    ["10.255.255.255", "private"],
    ["100.64.0.1", "carrier-grade NAT"],
    ["100.127.255.254", "carrier-grade NAT"],
    ["100.100.100.200", "carrier-grade NAT"], // Alibaba Cloud metadata
    ["127.0.0.1", "loopback"],
    ["127.1.2.3", "loopback"],
    ["169.254.169.254", "metadata"], // AWS / GCP / Azure metadata
    ["169.254.0.1", "link-local"],
    ["172.16.0.1", "private"],
    ["172.31.255.255", "private"],
    ["192.0.0.170", "IETF"],
    ["192.0.2.10", "documentation"],
    ["192.88.99.1", "6to4"],
    ["192.168.1.1", "private"],
    ["198.18.0.1", "benchmarking"],
    ["198.19.255.255", "benchmarking"],
    ["198.51.100.7", "documentation"],
    ["203.0.113.9", "documentation"],
    ["224.0.0.1", "multicast"],
    ["239.255.255.250", "multicast"],
    ["240.0.0.1", "reserved"],
    ["255.255.255.255", "broadcast"],
  ])("blocks %s (%s)", (ip, reason) => {
    const v = checkAddress(ip);
    expect(v.allowed).toBe(false);
    if (!v.allowed) expect(v.reason).toContain(reason);
  });

  it.each(["93.184.215.14", "8.8.8.8", "1.1.1.1", "172.15.255.255", "172.32.0.0", "100.63.255.255", "100.128.0.0", "192.169.0.1", "11.0.0.1", "223.255.255.255"])(
    "allows public %s",
    (ip) => expect(isPublicAddress(ip)).toBe(true),
  );

  it.each(["0x7f.0.0.1", "0177.0.0.1", "2130706433", "127.1", "127.0.0.1.", " ", "", "localhost", "1.2.3.4/24", "256.1.1.1", "1.2.3"])(
    "refuses non-canonical or invalid form %j",
    (ip) => expect(isPublicAddress(ip)).toBe(false),
  );
});

describe("checkAddress: IPv6", () => {
  it.each([
    ["::", "unspecified"],
    ["::1", "loopback"],
    ["0:0:0:0:0:0:0:1", "loopback"],
    ["fe80::1", "link-local"],
    ["fe80::1%eth0", "link-local"],
    ["fc00::1", "private"],
    ["fd00:ec2::254", "private"], // AWS IMDS over IPv6
    ["fd12:3456:789a::1", "private"],
    ["ff02::1", "multicast"],
    ["64:ff9b::7f00:1", "NAT64"],
    ["64:ff9b:1::1", "NAT64"],
    ["::7f00:1", "public IPv6"], // IPv4-compatible (deprecated) 127.0.0.1
    ["100::1", "public IPv6"], // discard prefix
    ["2001:db8::1", "documentation"],
    ["2001::1", "IETF"], // Teredo
    ["2001:2::1", "IETF"], // benchmarking
    ["2002:7f00:1::1", "6to4"], // 6to4 wrapping 127.0.0.1
    ["3fff::1", "documentation"],
    ["fec0::1", "public IPv6"], // deprecated site-local
  ])("blocks %s (%s)", (ip, reason) => {
    const v = checkAddress(ip);
    expect(v.allowed).toBe(false);
    if (!v.allowed) expect(v.reason).toContain(reason);
  });

  it.each([
    ["::ffff:127.0.0.1", "loopback"],
    ["::ffff:7f00:1", "loopback"],
    ["::ffff:169.254.169.254", "metadata"],
    ["::ffff:10.0.0.1", "private"],
    ["::ffff:192.168.0.1", "private"],
    ["0:0:0:0:0:ffff:a9fe:a9fe", "metadata"],
  ])("judges IPv4-mapped %s by its IPv4 address", (ip, reason) => {
    const v = checkAddress(ip);
    expect(v.allowed).toBe(false);
    if (!v.allowed) {
      expect(v.reason).toContain(reason);
      expect(v.reason).toContain("IPv4-mapped");
    }
  });

  it.each(["2606:4700:4700::1111", "2001:4860:4860::8888", "2a00:1450:4001:82a::200e", "::ffff:8.8.8.8"])("allows public %s", (ip) =>
    expect(isPublicAddress(ip)).toBe(true),
  );

  it.each(["[::1]", "::1::", "gggg::1", "2001:db8:::1"])("refuses invalid %j", (ip) => expect(isPublicAddress(ip)).toBe(false));
});

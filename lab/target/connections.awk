# Turns tcpdump lines into the same JSON the firewall sample uses.
# in: 1797210005.123 IP 10.77.0.20.51514 > 10.77.0.10.22: Flags [S], ...
{
  n = split($3, s, "."); m = split($5, d, "."); sub(":", "", d[m])
  printf "{\"time\":\"%s\",\"src_ip\":\"%s.%s.%s.%s\",\"dest_ip\":\"%s.%s.%s.%s\",\"dest_port\":%d,\"protocol\":\"tcp\",\"action\":\"observed\",\"bytes_out\":0}\n",
    strftime("%Y-%m-%dT%H:%M:%SZ", int($1), 1), s[1], s[2], s[3], s[4], d[1], d[2], d[3], d[4], d[m]
  fflush()
}

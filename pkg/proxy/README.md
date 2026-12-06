# proxy

来源于 [xjdrew/proxy](https://github.com/xjdrew/proxy)。提供 HTTP CONNECT、HTTPS CONNECT、SOCKS5 和 Shadowsocks 客户端。

HTTP/HTTPS 只支持 TCP；SOCKS5 使用原生 UDP association；Shadowsocks 支持 AEAD2017 的 aes-128-gcm、aes-256-gcm、chacha20-ietf-poly1305 TCP/UDP。UDP 不支持时由配置显式指定 direct/reject 回退，不在代理失败后自动直连。传输拨号通过调用方注入的上下文与出口执行；代理端点与凭据不得写入业务日志。

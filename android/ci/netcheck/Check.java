// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy.netcheck;

import android.app.Activity;
import android.app.Instrumentation;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.Bundle;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.InputStreamReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * An ordinary app UID, Android's real getaddrinfo, and two loopback-only test peers.
 * No component in this APK connects to an arbitrary destination or relays traffic.
 */
public final class Check extends Instrumentation {
    private static final int HTTP = 38297, DNS = 38298;
    private static final String ADDRESS = "198.18.13.10";
    private final AtomicInteger lookups = new AtomicInteger(), hits = new AtomicInteger();
    private String operation, name;

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        operation = args.getString("op", "check");
        name = args.getString("name", "scope58.example.com");
        start();
    }

    private static boolean valid(String host) {
        return host.matches("scope[a-z0-9-]{0,32}\\.example\\.com");
    }

    private static void background(Runnable work) {
        Thread thread = new Thread(work);
        thread.setDaemon(true);
        thread.start();
    }

    private void answer(DatagramSocket dns) {
        while (!dns.isClosed()) {
            byte[] b = new byte[1500];
            DatagramPacket packet = new DatagramPacket(b, b.length);
            try {
                dns.receive(packet);
                int size = packet.getLength();
                if (size < 17 || b[4] != 0 || b[5] != 1 || (b[2] & 128) != 0) continue;
                int p = 12;
                StringBuilder host = new StringBuilder();
                while (p < size && b[p] != 0) {
                    int len = b[p++] & 255;
                    if (len > 63 || p + len >= size) break;
                    if (host.length() != 0) host.append('.');
                    host.append(new String(b, p, len, StandardCharsets.US_ASCII));
                    p += len;
                }
                if (p + 5 > size || b[p] != 0 || !valid(host.toString())) continue;
                boolean a = b[p+1] == 0 && b[p+2] == 1;
                ByteArrayOutputStream result = new ByteArrayOutputStream();
                DataOutputStream out = new DataOutputStream(result);
                out.write(b, 0, 2);
                out.writeShort(0x8180);
                out.writeShort(1);
                out.writeShort(a ? 1 : 0);
                out.writeInt(0);
                out.write(b, 12, p + 5 - 12);
                if (a) {
                    out.writeShort(0xc00c);
                    out.writeShort(1);
                    out.writeShort(1);
                    out.writeInt(90);
                    out.writeShort(4);
                    out.writeInt(0xc6120d0a);
                    lookups.incrementAndGet();
                }
                byte[] data = result.toByteArray();
                dns.send(new DatagramPacket(data, data.length, packet.getSocketAddress()));
            } catch (java.io.IOException ignored) {
                if (dns.isClosed()) return;
            }
        }
    }

    private void serve(ServerSocket server) {
        while (!server.isClosed()) {
            try (Socket s = server.accept()) {
                s.setSoTimeout(2500);
                BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII));
                String hello = in.readLine();
                if (hello == null || !hello.startsWith("CONNECT ") || !hello.contains(":8080 ")) continue;
                String host = hello.substring(8, hello.indexOf(":8080 "));
                if (!valid(host) && !ADDRESS.equals(host)) continue;
                String line;
                while ((line = in.readLine()) != null && !line.isEmpty()) {}
                s.getOutputStream().write("HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                if (!"GET /rpcheck HTTP/1.1".equals(in.readLine())) continue;
                while ((line = in.readLine()) != null && !line.isEmpty()) {}
                hits.incrementAndGet();
                s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nonline-058".getBytes(StandardCharsets.US_ASCII));
            } catch (java.io.IOException ignored) {
                if (server.isClosed()) return;
            }
        }
    }

    private boolean checkHttp(InetAddress destination, Network binding) throws Exception {
        try (Socket s = new Socket()) {
            if (binding != null) binding.bindSocket(s);
            s.setSoTimeout(3500);
            s.connect(new java.net.InetSocketAddress(destination, 8080), 2500);
            s.getOutputStream().write(("GET /rpcheck HTTP/1.1\r\nHost: " + name + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII));
            for (String line; (line = in.readLine()) != null;) {
                if (line.equals("online-058")) return true;
            }
        }
        return false;
    }

    // Instrumentation force-stops the UID between probes. Do not issue
    // getaddrinfo during its teardown or while Android blocks that UID.
    // This waits for connectivity, never retries or warms up DNS or HTTP.
    private Network awaitDefaultNetwork(Bundle result) throws Exception {
        ConnectivityManager manager = getTargetContext().getSystemService(ConnectivityManager.class);
        CountDownLatch allowed = new CountDownLatch(1);
        ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
            @Override public void onBlockedStatusChanged(Network network, boolean blocked) {
                if (!blocked) allowed.countDown();
            }
        };
        manager.registerDefaultNetworkCallback(callback);
        try {
            if (!allowed.await(6, TimeUnit.SECONDS)) throw new IllegalStateException("no usable network");
            Network network = manager.getActiveNetwork();
            if (network == null) throw new IllegalStateException("lost default network");
            result.putString("network", network.toString());
            return network;
        } finally {
            manager.unregisterNetworkCallback(callback);
        }
    }

    // The matching GitHub-hosted test server only speaks two synthetic replies.
    // Exercise unconnected, wildcard-bound UDP as used by QUIC clients as well
    // as TCP. Do not bind either socket to a particular Android Network.
    private void route(Bundle result) throws Exception {
        awaitDefaultNetwork(result);
        InetAddress dest = InetAddress.getByName("198.18.10.17");
        try (Socket socket = new Socket()) {
            socket.connect(new java.net.InetSocketAddress(dest, 8080), 4000);
            socket.setSoTimeout(5000);
            socket.getOutputStream().write(("GET /pinned HTTP/1.1\r\nHost: app.example.net\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            BufferedReader input = new BufferedReader(new InputStreamReader(
                    socket.getInputStream(), StandardCharsets.US_ASCII));
            for (String line; (line = input.readLine()) != null;) {
                if (line.matches("exit-[ABC]")) result.putString("tcp", line);
            }
        }
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(5000);
            byte[] data = "rp-route".getBytes(StandardCharsets.US_ASCII);
            socket.send(new DatagramPacket(data, data.length, dest, 18888));
            DatagramPacket reply = new DatagramPacket(new byte[32], 32);
            socket.receive(reply);
            if (!dest.equals(reply.getAddress()) || reply.getPort() != 18888)
                throw new IllegalStateException("unexpected sender");
            String value = new String(reply.getData(), 0, reply.getLength(), StandardCharsets.US_ASCII);
            if (value.matches("exit-[ABC]")) result.putString("udp", value);
        }
    }

    private void lanDns(Bundle result) throws Exception {
        awaitDefaultNetwork(result);
        // Only the isolated emulator's host alias. Never probe a public resolver.
        try (Socket socket = new Socket()) {
            socket.connect(new java.net.InetSocketAddress("10.0.2.2", 53), 4000);
            socket.setSoTimeout(4000);
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            DataInputStream in = new DataInputStream(socket.getInputStream());
            byte[] q = new byte[]{81, 73, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
                6, 'w','e','b','a','p','p', 7, 'e','x','a','m','p','l','e',
                3, 'n','e','t', 0, 0, 1, 0, 1};
            for (int count=0; count<2; count++) {
                q[1]++;
                out.writeShort(q.length);
                out.write(q);
                out.flush();
                int n = in.readUnsignedShort();
                if (n < q.length + 16 || n > 4096) return;
                byte[] response = new byte[n];
                in.readFully(response);
                if (response[0]!=q[0] || response[1]!=q[1] || (response[2]&128)==0 ||
                    (response[3]&15)!=0 || response[7]!=1 || (response[n-4]&255)!=198 ||
                    response[n-3]!=18 || response[n-2]!=10 || response[n-1]!=17) return;
            }
            result.putString("tcp", "fixture");
        }
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        int status = Activity.RESULT_CANCELED;
        try {
            if ("landns".equals(operation)) {
                lanDns(result);
                finish(Activity.RESULT_OK, result);
                return;
            }
            if ("webdns".equals(operation) || "cachedns".equals(operation)) {
                Network network = awaitDefaultNetwork(result);
                ConnectivityManager manager = getTargetContext().getSystemService(ConnectivityManager.class);
                result.putString("resolvers", manager.getLinkProperties(network).getDnsServers().toString());
                String host = "cachedns".equals(operation) ? "refresh.example.net" : "webapp.example.net";
                result.putString("target", InetAddress.getByName(host).getHostAddress());
                finish(Activity.RESULT_OK, result);
                return;
            }
            if ("route".equals(operation)) {
                route(result);
                finish(Activity.RESULT_OK, result);
                return;
            }
            if (!valid(name)) throw new IllegalArgumentException();
            InetAddress loopback = InetAddress.getByName("127.0.0.1");
            try (DatagramSocket dns = new DatagramSocket(DNS, loopback);
                 ServerSocket http = new ServerSocket(HTTP, 5, loopback)) {
                background(() -> answer(dns));
                background(() -> serve(http));
                if ("serve".equals(operation)) {
                    for (int i = 0; i < 150 && hits.get() == 0; i++) Thread.sleep(100);
                    Thread.sleep(150);
                } else {
                    Network network = awaitDefaultNetwork(result);
                    Network binding = "bound".equals(operation) ? network : null;
                    String resolved;
                    InetAddress destination = null;
                    try {
                        destination = binding == null ? InetAddress.getByName(name) : binding.getByName(name);
                        resolved = ADDRESS.equals(destination.getHostAddress()) ? "fixture" : "other";
                    } catch (java.net.UnknownHostException e) {
                        resolved = "negative";
                        result.putString("reason", String.valueOf(e.getCause()));
                    }
                    result.putString("resolver", resolved);
                    if (("check".equals(operation) || binding != null) && "fixture".equals(resolved)) {
                        result.putString("http", checkHttp(destination, binding) ? "fixture" : "failed");
                    }
                }
                status = Activity.RESULT_OK;
            }
        } catch (Exception e) {
            result.putString("error", e.getClass().getSimpleName());
        }
        result.putInt("queries", lookups.get());
        result.putInt("requests", hits.get());
        finish(status, result);
    }
}

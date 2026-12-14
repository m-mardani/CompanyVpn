package io.github.companyvpn;

import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;

/** Follow Android's best internet network even when the app's default becomes the VPN. */
final class InternetMonitor extends ConnectivityManager.NetworkCallback implements AutoCloseable {
    private final ConnectivityManager manager;
    private final HandlerThread thread = new HandlerThread("company-network");
    final ActiveLink<Network> link = new ActiveLink<>();

    InternetMonitor(ConnectivityManager manager) {
        this.manager = manager;
        NetworkRequest.Builder builder = new NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN);
        NetworkRequest request = builder.build();
        thread.start();
        try {
            Handler handler = new Handler(thread.getLooper());
            if (Build.VERSION.SDK_INT >= 31) {
                manager.registerBestMatchingNetworkCallback(request, this, handler);
            } else {
                // Android 10–11 lack the passive best-match API.
                manager.requestNetwork(request, this, handler);
            }
        } catch (RuntimeException e) {
            thread.quitSafely();
            throw e;
        }
    }

    @Override public void onAvailable(Network network) { link.available(network); }
    @Override public void onLost(Network network) { link.lost(network); }
    @Override public void onBlockedStatusChanged(Network network, boolean blocked) {
        link.blocked(network, blocked);
    }
    @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
        link.suspended(network, !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED));
    }
    @Override public void close() {
        link.detach();
        try { manager.unregisterNetworkCallback(this); }
        finally { thread.quitSafely(); }
    }
}

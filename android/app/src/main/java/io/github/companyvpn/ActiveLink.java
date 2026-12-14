package io.github.companyvpn;

/** A single network chosen by Android. Old callbacks cannot retire its successor. */
final class ActiveLink<T> {
    private T best;
    private boolean blocked, suspended;
    private Runnable cancel;

    synchronized void available(T next) {
        if (next.equals(best)) return;
        best = next;
        blocked = suspended = false;
        retire();
    }

    synchronized void lost(T network) {
        if (!network.equals(best)) return;
        best = null;
        retire();
    }

    synchronized void blocked(T network, boolean value) {
        if (!network.equals(best)) return;
        blocked = value;
        if (blocked) retire();
    }

    synchronized void suspended(T network, boolean value) {
        if (!network.equals(best)) return;
        suspended = value;
        if (suspended) retire();
    }

    synchronized T current() {
        return blocked || suspended ? null : best;
    }

    synchronized boolean attach(T network, Runnable interrupt) {
        if (!network.equals(current())) return false;
        cancel = interrupt;
        return true;
    }

    synchronized void detach() { cancel = null; }

    private void retire() {
        Runnable old = cancel;
        cancel = null;
        if (old != null) old.run();
    }
}

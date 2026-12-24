package net.sdpp;

/**
 * What a private key file says about itself while it is still locked ({@link Sdpp#keyFileLabel(byte[])}): the domain and
 * selector it signs for, and whether its key is encrypted. The label is not authenticated; only the published key record
 * proves that a key belongs to a domain and selector.
 */
public record KeyLabel(String domain, String selector, boolean encrypted) {
}

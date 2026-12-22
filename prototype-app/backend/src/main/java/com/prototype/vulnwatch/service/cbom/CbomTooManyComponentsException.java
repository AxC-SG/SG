package com.prototype.vulnwatch.service.cbom;

import java.io.IOException;

/** A CBOM declares more cryptographic assets than {@code app.cbom.max-components} allows. */
public class CbomTooManyComponentsException extends IOException {
    private final int declared;
    private final int limit;

    public CbomTooManyComponentsException(int declared, int limit) {
        super("The CBOM declares " + declared + " cryptographic assets; at most " + limit + " are accepted per document."
                + " Split it into one CBOM per application or service.");
        this.declared = declared;
        this.limit = limit;
    }

    public int declared() { return declared; }

    public int limit() { return limit; }
}

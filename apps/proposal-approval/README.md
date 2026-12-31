# Proposal approval demonstration

This browser demonstration uses fictional data. It checks a public test authorization
with the classical verifier from Hosted Verify. The registry and revocation state are
simulated. The page never contacts Hosted Verify.

You play the manager with a temporary signing key. A simulated send also needs your
unused, single-use approval for the exact proposal. The page checks that decision with
`@bolyra/receipts`. Editing keeps the signed decision. Reuse makes a new presentation
with a self-asserted one-time value.

The page verifies no human identity, live agent or zero-knowledge proof. It sends no
email or usage signals. Demo state stays in memory and clears on reload. Hosting access
logs record page requests. This example provides no production enforcement or delivery
guarantee.

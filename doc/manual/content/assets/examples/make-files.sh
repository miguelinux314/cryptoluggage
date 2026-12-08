#!/bin/sh
# Sample files for the manual's examples: a small tree, nothing personal.
mkdir -p archive/contracts archive/photos archive/keys work/ideas
echo "Lease: 12 months, renewable." > archive/contracts/lease.txt
echo "Car insurance: policy 0042." > archive/contracts/insurance.txt
echo "Server key (a placeholder, not a real key)." > archive/keys/server.pem
echo "Meeting notes" > notes.txt
echo "Release notes: version 2 is out." > work/report.txt
echo "- try the TPM keyslot" > work/ideas/next.txt
cp "$CL_DOCS_ASSETS/cryptoluggage.png" archive/photos/logo.png
cp "$CL_DOCS_ASSETS/lock.png" archive/photos/lock.png

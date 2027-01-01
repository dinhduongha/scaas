# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""A scan asks the same requests whether a record reads or not (ARCH-POS-0013): one request more for each that reads is seen."""

TASKS["reads"] = [
    (
        "request-more-for-a-record-that-reads",
        [
            (
                f"{POOL}/scan.rs",
                "    w.tries((same, now.len()), |_| true, &mut o).await?;\n",
                "    w.tries((same, now.len()), |_| true, &mut o).await?;\n"
                "    for _ in &o.scanned {\n"
                "        reader.head().await?;\n"
                "    }\n",
            )
        ],
        sdk("no_request_tells_whether_a_record_reads::received"),
        "another handle",
    ),
]

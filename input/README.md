# Input Files Structure

This directory contains all input files for the AUVAP pipeline.

## Directory Structure

```
input/
├── scans/          # Production scan files
│   ├── *.nessus    # Nessus scan results
│   ├── *.xml       # XML scan exports
│   └── *.nmap      # Nmap scan results
└── samples/        # Sample files for testing
    ├── sample_nessus.xml
    └── sample_nmap.xml
```

## Usage

- Place your Nessus scan files in `input/scans/`
- The pipeline will read from this directory
- Sample files for testing go in `input/samples/`

## Supported Formats

- **Nessus**: `.nessus`, `.xml` files
- **Nmap**: `.nmap`, `.xml` files

## Example

To run the pipeline with a scan file:
```bash
python run_pipeline.py
# Uses: input/scans/sample_nessus.xml
```
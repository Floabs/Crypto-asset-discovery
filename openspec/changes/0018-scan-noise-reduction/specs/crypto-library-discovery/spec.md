## ADDED Requirements

### Requirement: syft failures are explained
When syft returns no readable SBOM, the scanner SHALL record a note with the reason (exit code, signal or time limit, and syft's error line), keep syft's error output under raw/sbom/ and leave no empty SBOM file behind. When syft reports an error but wrote an SBOM, the scanner SHALL use it and note that it may be incomplete.

#### Scenario: Out of memory
- GIVEN syft is killed with SIGKILL after it created its output file
- WHEN the sbom module runs
- THEN the report says that syft was killed, probably for lack of memory, and no empty SBOM file remains

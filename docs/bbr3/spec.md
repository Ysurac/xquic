## ADDED Requirements
### Requirement: Explicit selection
Enabled builds SHALL allow bbr3 on either endpoint.
#### Scenario: normal transfer
- WHEN both peers select bbr3
- THEN echo completes and each path owns independent estimates
#### Scenario: disabled build
- WHEN bbr3 is requested
- THEN the endpoint rejects the option without falling through to BBR1

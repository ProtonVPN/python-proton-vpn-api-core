@kill_switch
Feature: Kill switch turned on by another user

  The kill switch is machine-wide: once a user turns it on, only that user or root can change it, and connecting
  while another user's kill switch is on fails. The way out is the script this package ships, run as root (clients run
  it through pkexec, which asks for an administrator password; that flow is tested by the clients). "Another user" is
  root: run these on a test VM only.

  Background:
    Given another user turned on the kill switch

  Scenario: Connecting fails
     When I try to connect
     Then connecting fails because I do not own the kill switch
      And the kill switch is owned by another user

  Scenario: Root turns off another user's kill switch, and then I can connect
     When root runs the script that turns off the kill switch
     Then the kill switch is off
     When I try to connect
     Then connecting turns on my kill switch

  Scenario: The script can't turn off another user's kill switch without root
     When I run the script that turns off the kill switch
     Then the script fails
      And the kill switch is owned by another user

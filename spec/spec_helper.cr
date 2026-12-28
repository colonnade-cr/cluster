require "spec"
require "../src/colonnade-cluster"

def wait_until(timeout : Time::Span = 3.seconds, interval : Time::Span = 10.milliseconds, &block : -> Bool) : Bool
  deadline = Time.instant + timeout
  loop do
    return true if yield
    return false if Time.instant >= deadline
    sleep(interval)
  end
end

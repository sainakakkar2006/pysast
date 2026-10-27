import os
import subprocess

# should flag - variable in os.system
host = input("enter host: ")
os.system("ping " + host)
os.system(f"ping {host}")

# should flag - whole command is a variable
command = "ping " + host
os.system(command)

# should NOT flag - hardcoded string only
os.system("clear")
os.system("ls -la")


# should NOT flag - correct list formation
subprocess.run(["ping", host])

# should NOT flag - wrong order but still a list so checker skips it
#---- this will crash at runtime but checker does not catch logic errors
#subprocess.run([host, "ping"])
# subprocess.run with a string and shell=True (risky)
subprocess.run(f"ping {host}", shell=True)
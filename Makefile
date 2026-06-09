# Compiler and flags
CC = gcc
CFLAGS = -Wall -Wextra -pthread

# Target name (final executable)
TARGET = cshark

# Automatically collect all .c files in this directory
SRC = $(wildcard *.c)

# Object files (.o)
OBJ = $(SRC:.c=.o)

# Default rule
all: $(TARGET)

# Linking step
$(TARGET): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^

# Compilation step
%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

# Clean up build files
clean:
	rm -f $(OBJ) $(TARGET)

# Run the program
run: $(TARGET)
	./$(TARGET)

# Rebuild everything
rebuild: clean all

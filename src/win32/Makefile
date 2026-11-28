# Build the native Windows client with MinGW-w64.
#
#   make -f Makefile.mingw
#
CXX := x86_64-w64-mingw32-g++

TARGET = cpp-tunnel-client.exe
SOURCES = \
	client_main.cpp \
	win_presence.cpp \
	win_reverse_udp.cpp \
	win_session.cpp \
	win_udp_relay.cpp \
	win_config.cpp \
	../common/crypto.cpp \
	../common/protocol.cpp \
	../common/config_util.cpp

CXXFLAGS := -std=c++11 -O2 -Wall -Wextra -D_WIN32_WINNT=0x0600 \
	-I. -I.. -I../common
LDFLAGS := -static-libgcc -static-libstdc++
LIBS := -lws2_32 -lbcrypt

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SOURCES)
	$(CXX) $(CXXFLAGS) -o $@ $(SOURCES) $(LDFLAGS) $(LIBS)

clean:
	rm -f $(TARGET)
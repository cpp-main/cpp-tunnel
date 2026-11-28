.PHONY: all clean distclean test

CXX ?= g++
TBOX_STAGING ?= $(HOME)/.tbox

EXE_CLIENT = cpp-tunnel-client
EXE_SERVER = cpp-tunnel-server

COMMON_OBJECTS = \
	common/crypto.o \
	common/protocol.o \
	common/config_util.o

CLIENT_OBJECTS = \
	app_client.o \
	client/create.o \
	client/module.o \
	client/presence.o \
	client/reverse_tcp_starter.o \
	client/reverse_udp.o \
	client/session.o \
	client/udp_relay.o \
	$(COMMON_OBJECTS)

SERVER_OBJECTS = \
	app_server.o \
	server/create.o \
	server/dashboard.o \
	server/module.o \
	server/reverse_manager.o \
	server/session.o \
	$(COMMON_OBJECTS)

OPT ?= -O2 -g -fno-omit-frame-pointer
CXXFLAGS := -std=c++11 -Wall -Wextra $(OPT) -I. -I$(TBOX_STAGING)/include \
	-DLOG_MODULE_ID='"cpp-tunnel"' -MMD -MP
LDFLAGS := -L$(TBOX_STAGING)/lib -rdynamic

LIBS := \
	-ltbox_dns \
	-ltbox_http \
	-ltbox_main \
	-ltbox_coroutine \
	-ltbox_terminal \
	-ltbox_network \
	-ltbox_eventx \
	-ltbox_event \
	-ltbox_log \
	-ltbox_trace \
	-ltbox_util \
	-ltbox_base \
	-lpthread \
	-ldl

all: $(EXE_CLIENT) $(EXE_SERVER)

$(EXE_CLIENT): $(CLIENT_OBJECTS)
	$(CXX) -o $@ $^ $(LDFLAGS) $(LIBS)

$(EXE_SERVER): $(SERVER_OBJECTS)
	$(CXX) -o $@ $^ $(LDFLAGS) $(LIBS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

test:
	$(CXX) -std=c++11 -Wall -Wextra -I. ../tests/crypto_test.cpp \
		common/crypto.cpp common/protocol.cpp -o crypto_test
	./crypto_test

clean:
	rm -f $(CLIENT_OBJECTS) $(SERVER_OBJECTS) crypto_test
	rm -f $(CLIENT_OBJECTS:.o=.d) $(SERVER_OBJECTS:.o=.d)

distclean: clean
	rm -f $(EXE_CLIENT) $(EXE_SERVER)

-include $(CLIENT_OBJECTS:.o=.d) $(SERVER_OBJECTS:.o=.d)
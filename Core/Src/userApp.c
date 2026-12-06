/***************************************************************************************************
* userApp.c
*
*  Based on the MQTT demo by Niall.OKeeffe@atu.ie (Oct 3, 2025)
*  Modified by Sami Hammar (Nov-Dec 2026)
*
* Secure IoT Node
* The board sends signed temperature readings to Adafruit IO and checks
* everything it gets from the cloud before using it.
* - Signed messages (HMAC-SHA256 + counter) stop fake and replayed data
* - Dashboard commands are checked (allowed list, range, rate limit)
* - Alarm if the board is moved while ARMED (accelerometer)
* - No encryption yet (port 1883)
*
* Before running the code:
* 1. WiFi_Credentials.h: WiFi name and password
* 2. CloudBrokerCredentials.h: Adafruit IO username and key
* 3. SecretKey.h: HMAC key
* 4. Create the six feeds in Adafruit IO
*
* What it does
* 1. Gets the time from st.com and starts the RTC (1 second interrupt)
* 2. Connects to WiFi and the Adafruit IO MQTT broker
* 3. Publishes: secure-telemetry, verified-temp, security-events, tamper-state
* 4. Subscribes: secure-telemetry, device-control, led-brightness
* 5. Sends a signed temperature every 10 s or on button press
* 6. Buttons: ARM / DISARM / LOCKDOWN, slider: LED1 brightness (PWM)
* 7. TIM6 interrupt every 100 ms to check the accelerometer
* 8. Rejected messages go to PuTTY and the security-events feed
********************************************************************************************************
 *
 */

#include "main.h"
#include "userApp.h"
#include "security.h"
#include "control.h"
#include "tamper.h"
#include "stm32l475e_iot01_tsensor.h"
#include "stm32l475e_iot01_accelero.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PUBLISH_INTERVAL_S 10	//Adafruit free limit: 30 messages/min
#define EVENT_MIN_GAP_S    4	//min seconds between security events

extern UART_HandleTypeDef huart1;
extern RNG_HandleTypeDef hrng;
extern TIM_HandleTypeDef htim2;	//LED1 brightness PWM
extern TIM_HandleTypeDef htim6;	//100 ms timer for tamper check
extern int network_wr(Network* n, unsigned char* buffer, int len, int timeout_ms);
extern int network_rd(Network* n, unsigned char* buffer, int len, int timeout_ms);
extern int net_if_init(void * if_ctxt);
extern int net_if_deinit(void * if_ctxt);
extern int net_if_reinit(void * if_ctxt);
extern int wifi_net_if_init(void * if_ctxt);

uint8_t timeDisplay = 0, publishTemperature = 0;
static uint8_t secondsCount = 0;

//Feed topics
static char topicTelemetry[MQTT_TOPIC_BUFFER_SIZE];	//signed messages
static char topicVerified[MQTT_TOPIC_BUFFER_SIZE];	//checked values for the gauge
static char topicEvents[MQTT_TOPIC_BUFFER_SIZE];	//security log
static char topicTamper[MQTT_TOPIC_BUFFER_SIZE];	//1 = tamper alarm, 0 = clear
static char topicControl[MQTT_TOPIC_BUFFER_SIZE];	//dashboard buttons: ARM / DISARM / LOCKDOWN
static char topicBrightness[MQTT_TOPIC_BUFFER_SIZE];	//dashboard slider: 0-100

//Seconds since start-up
static volatile uint32_t uptimeSeconds = 0;

//Messages from the dashboard
static volatile uint8_t controlPending = 0, brightnessPending = 0;
static char controlMsg[CTL_MAX_LEN + 1], brightnessMsg[CTL_MAX_LEN + 1];
static size_t controlLen, brightnessLen;	//real message length

//Separate rate limit for buttons and slider
static ctl_rate_t cmdLimiter, brightLimiter;
static uint8_t lockdown = 0;
static uint32_t lastEventTime = 0;
static uint8_t eventSent = 0;

//Tamper detection
static volatile uint8_t tamperPoll = 0;
static tamper_t tamper;
static uint8_t accelOk = 0;	//0 = accelerometer not working

//Result of the last check
static volatile uint8_t verifyPending = 0;
static sec_result_t lastResult;
static int32_t lastVerifiedTemp;

net_hnd_t hnet;
Network network;
MQTTPacket_connectData options = MQTTPacket_connectData_initializer;
net_sockhnd_t socket;


typedef struct {
  char *HostName;
  char *HostPort;
  char *ConnSecurity;
  char *MQClientId;
  char *MQUserName;
  char *MQUserPwd;
#ifdef LITMUS_LOOP
  char *LoopTopicId;
#endif
} device_config_t;

/*------------------------------------------------------------------
 * RTC timer event callback function
 * Runs every second
 ------------------------------------------------------------------*/
void HAL_RTCEx_WakeUpTimerEventCallback (RTC_HandleTypeDef * hrtc) {
	timeDisplay = 1;
	uptimeSeconds++;
	if (++secondsCount >= PUBLISH_INTERVAL_S) {
		secondsCount = 0;
		publishTemperature = 1;
	}
}



void HAL_GPIO_EXTI_Callback(uint16_t GPIO_Pin)
{
  switch (GPIO_Pin)
  {
	case (GPIO_PIN_1):
	{
		SPI_WIFI_ISR();
		break;
	}

	case (BUTTON_EXTI13_Pin) :
	{
		printf("User button pressed\r\n\n");
		publishTemperature = 1;
		break;	//was missing in the original
	}

    default:
    {
      break;
    }
  }
}

//TIM6 interrupt every 100 ms, only sets a flag
void HAL_TIM_PeriodElapsedCallback(TIM_HandleTypeDef *htim)
{
	if (htim->Instance == TIM6) {
		tamperPoll = 1;
	}
}

/*--------------------------------------------------------------------------
 * Subscribe message callback function
 * Called every time a publish meassage is received from a subscribed topic
 --------------------------------------------------------------------------*/
void subscribeMessageHandler(MessageData* data)
{
	static char mqtt_msg[MQTT_MSG_BUFFER_SIZE], mqtt_topic[MQTT_TOPIC_BUFFER_SIZE];
	size_t msgLen = data->message->payloadlen;
	size_t topicLen = data->topicName->lenstring.len;

	//Limit the length so a long message can't overflow mqtt_msg
	if (msgLen >= sizeof(mqtt_msg)) msgLen = sizeof(mqtt_msg) - 1;
	if (topicLen >= sizeof(mqtt_topic)) topicLen = sizeof(mqtt_topic) - 1;
	memcpy(mqtt_msg, data->message->payload, msgLen);
	mqtt_msg[msgLen] = '\0';
	memcpy(mqtt_topic, data->topicName->lenstring.data, topicLen);
	mqtt_topic[topicLen] = '\0';

	printf("\r\nReceived on %s: %s\r\n", mqtt_topic, mqtt_msg);

	if (strcmp(mqtt_topic, topicTelemetry) == 0) {
		//Check here, publish from the main loop (not safe inside the callback)
		lastResult = sec_verify(mqtt_msg, msgLen, &lastVerifiedTemp);
		verifyPending = 1;
	}
	else if (strcmp(mqtt_topic, topicControl) == 0) {
		//Ignore the IDLE sent when a button is released
		if (data->message->payloadlen == 4 && memcmp(mqtt_msg, "IDLE", 4) == 0) {
			return;
		}
		//Copy the message, keep the real length for the length check
		size_t n = (msgLen > CTL_MAX_LEN) ? CTL_MAX_LEN : msgLen;
		memcpy(controlMsg, mqtt_msg, n);
		controlMsg[n] = '\0';
		controlLen = data->message->payloadlen;
		controlPending = 1;
	}
	else if (strcmp(mqtt_topic, topicBrightness) == 0) {
		size_t n = (msgLen > CTL_MAX_LEN) ? CTL_MAX_LEN : msgLen;
		memcpy(brightnessMsg, mqtt_msg, n);
		brightnessMsg[n] = '\0';
		brightnessLen = data->message->payloadlen;
		brightnessPending = 1;
	}
}


//Publish text to a topic
static void publishString(MQTTClient *client, const char *topic, const char *text)
{
	MQTTMessage msg;
	memset(&msg, 0, sizeof(msg));
	msg.qos = QOS0;
	msg.payload = (char *)text;
	msg.payloadlen = strlen(text);
	if (MQTTPublish(client, topic, &msg) != MQSUCCESS) {
		printf("Publish to %s failed\r\n", topic);
	}
}

//Log a security event to PuTTY and the cloud
//urgent = 1 skips the 4 s limit (BOOT, TAMPER, ARM/DISARM/LOCKDOWN)
static void publishEvent(MQTTClient *client, const char *text, uint8_t urgent)
{
	printf("SECURITY EVENT: %s\r\n", text);
	if (!urgent && eventSent && (uint32_t)(uptimeSeconds - lastEventTime) < EVENT_MIN_GAP_S) {
		printf("(not sent to cloud: event throttle)\r\n");
		return;
	}
	eventSent = 1;
	lastEventTime = uptimeSeconds;
	publishString(client, topicEvents, text);
}

//Flash LED2 3 times, ends in the same state
static void flashLed2(void)
{
	for (int i = 0; i < 6; i++) {
		HAL_GPIO_TogglePin(LED2_GPIO_Port, LED2_Pin);
		HAL_Delay(100);
	}
}

//Log a rejected message, e.g. REJECT cmd 'rm -rf /': unknown
static void logReject(MQTTClient *client, const char *what, const char *msg, size_t len, ctl_result_t r)
{
	char clean[CTL_MAX_LEN + 1];
	char text[64];

	ctl_sanitize(msg, len, clean, sizeof(clean));
	snprintf(text, sizeof(text), "REJECT %s '%s': %s", what, clean, ctl_result_str(r));
	publishEvent(client, text, 0);
}

//Subscribe to one topic
static void subscribeTopic(MQTTClient *client, char *topic)
{
	int32_t ret = MQTTSubscribe(client, topic, QOS0, (subscribeMessageHandler));
	if (ret != MQSUCCESS) {
		printf("\n\rSubscribe to %s failed: %ld\r\n", topic, ret);
	}
	else {
		printf("\n\rSubscribed to %s\r\n", topic);
		MQTTYield(client, 500);
	}
}

//Run a command that passed all checks
static void applyCommand(MQTTClient *client, ctl_cmd_t cmd)
{
	int16_t xyz[3];

	switch (cmd) {
	case CMD_ARM:
		if (!accelOk) {	//accelerometer not working
			publishEvent(client, "ARM refused: tamper sensor fault", 1);
			break;
		}
		if (tamper.tripped) {	//alarm on, DISARM first
			publishEvent(client, "ARM refused: alarm active, DISARM first", 1);
			break;
		}
		BSP_ACCELERO_AccGetXYZ(xyz);	//save current position
		tamper_arm(&tamper, xyz);
		publishEvent(client, "ARMED", 1);
		break;
	case CMD_DISARM:
		if (tamper.tripped) {
			publishString(client, topicTamper, "0");	//only on change
		}
		tamper_disarm(&tamper);
		lockdown = 0;
		HAL_GPIO_WritePin(LED2_GPIO_Port, LED2_Pin, GPIO_PIN_RESET);
		publishEvent(client, "DISARMED", 1);
		break;
	case CMD_LOCKDOWN:
		lockdown = 1;
		HAL_GPIO_WritePin(LED2_GPIO_Port, LED2_Pin, GPIO_PIN_SET);
		publishEvent(client, "LOCKDOWN - brightness control frozen", 1);
		break;
	}
}

void userApp() {
	char signedMsg[SEC_MAX_MSG_LEN];
	char textBuf[64];
	int32_t tempTenths;
	uint32_t sessionId;
	int32_t ret;

	//Network and MQTT variables
	MQTTClient client;

	//RTC variables
	RTC_TimeTypeDef sTime;
	RTC_DateTypeDef sDate;
	char timeBuffer[40];

	printf("Starting user application\r\n\n");

	//LED off at initialisation
	HAL_GPIO_WritePin(LED2_GPIO_Port, LED2_Pin, GPIO_PIN_RESET);

	//Temperature sensor (HTS221)
	if (BSP_TSENSOR_Init() != TSENSOR_OK) {
		printf("Temperature sensor init failed\r\n");
	}

	//Accelerometer (LSM6DSL)
	accelOk = (BSP_ACCELERO_Init() == ACCELERO_OK);
	if (!accelOk) {
		printf("Accelerometer init failed\r\n");
	}
	HAL_TIM_Base_Start_IT(&htim6);	//100 ms interrupt

	//Random session id from the hardware RNG
	if (HAL_RNG_GenerateRandomNumber(&hrng, &sessionId) != HAL_OK) {
		printf("RNG failed - halting\r\n");
		while(1);
	}
	sec_init(sessionId);
	printf("Security session id: %08lX\r\n", (unsigned long)sessionId);

	//Feed topics (create these feeds in Adafruit IO)
	snprintf(topicTelemetry, sizeof(topicTelemetry), "%s/feeds/secure-telemetry", CloudBroker_Username);
	snprintf(topicVerified, sizeof(topicVerified), "%s/feeds/verified-temp", CloudBroker_Username);
	snprintf(topicEvents, sizeof(topicEvents), "%s/feeds/security-events", CloudBroker_Username);
	snprintf(topicTamper, sizeof(topicTamper), "%s/feeds/tamper-state", CloudBroker_Username);
	snprintf(topicControl, sizeof(topicControl), "%s/feeds/device-control", CloudBroker_Username);
	snprintf(topicBrightness, sizeof(topicBrightness), "%s/feeds/led-brightness", CloudBroker_Username);

	//Start LED1 PWM, LED off
	HAL_TIM_PWM_Start(&htim2, TIM_CHANNEL_1);
	__HAL_TIM_SET_COMPARE(&htim2, TIM_CHANNEL_1, 0);

	//Connect to Adafruit IO MQTT broker
	brokerConnect(&client);

	//Subscribe to the feeds
	subscribeTopic(&client, topicTelemetry);
	subscribeTopic(&client, topicControl);
	subscribeTopic(&client, topicBrightness);
	HAL_Delay(1000);

	//Log the reboot
	snprintf(textBuf, sizeof(textBuf), "BOOT session=%08lX", (unsigned long)sessionId);
	publishEvent(&client, textBuf, 1);	//urgent
	publishString(&client, topicTamper, "0");


	while(1) {
		ret = MQTTYield(&client, 100);	//check for published messages from cloud - do not remove!

		//Display date/time every second
		if(timeDisplay) {
			timeDisplay = 0;
			HAL_RTC_GetTime(&hrtc, &sTime, RTC_FORMAT_BIN);
			HAL_RTC_GetDate(&hrtc, &sDate, RTC_FORMAT_BIN);
			sprintf(timeBuffer, "%02d/%02d/%02d %02d:%02d:%02d\r\n", sDate.Date, sDate.Month, sDate.Year, sTime.Hours+1, sTime.Minutes, sTime.Seconds);
			printf("%s", timeBuffer);
		}

		//Every 10 s or on button press: read, sign and publish the temperature
		if(publishTemperature) {
			publishTemperature = 0;
			tempTenths = (int32_t)(BSP_TSENSOR_ReadTemp() * 10.0f);	//23.1C -> 231

			if (sec_sign(tempTenths, signedMsg, sizeof(signedMsg)) > 0) {
				publishString(&client, topicTelemetry, signedMsg);
				printf("Published signed: %s\r\n", signedMsg);
			}
			else {
				printf("Signing failed\r\n");
			}
		}

		//Telemetry message checked
		if(verifyPending) {
			verifyPending = 0;
			printf("Verification: %s\r\n", sec_result_str(lastResult));

			if (lastResult == SEC_OK) {
				//Only real data goes to the gauge
				snprintf(textBuf, sizeof(textBuf), "%s%ld.%ld", (lastVerifiedTemp < 0) ? "-" : "",
				         labs(lastVerifiedTemp) / 10, labs(lastVerifiedTemp) % 10);
				publishString(&client, topicVerified, textBuf);
			}
			else {
				//Attack: log it and flash LED2
				publishEvent(&client, sec_result_str(lastResult), 0);
				flashLed2();
			}
		}

		//Dashboard button: check, rate limit, run
		if (controlPending) {
			ctl_cmd_t cmd;
			ctl_result_t r;
			controlPending = 0;

			r = ctl_parse_command(controlMsg, controlLen, &cmd);
			if (r == CTL_OK && !ctl_rate_allow(&cmdLimiter, uptimeSeconds)) r = CTL_RATE;

			if (r == CTL_OK) {
				applyCommand(&client, cmd);
			}
			else {
				logReject(&client, "cmd", controlMsg, controlLen, r);
			}
		}

		//Dashboard slider: check, lockdown, rate limit, set PWM
		if (brightnessPending) {
			uint8_t percent;
			ctl_result_t r;
			brightnessPending = 0;

			r = ctl_parse_brightness(brightnessMsg, brightnessLen, &percent);
			if (r == CTL_OK && lockdown) r = CTL_LOCKED;
			if (r == CTL_OK && !ctl_rate_allow(&brightLimiter, uptimeSeconds)) r = CTL_RATE;

			if (r == CTL_OK) {
				__HAL_TIM_SET_COMPARE(&htim2, TIM_CHANNEL_1, percent * 10);	//0..1000
				printf("LED1 brightness %u%%\r\n", percent);
			}
			else {
				logReject(&client, "brightness", brightnessMsg, brightnessLen, r);
			}
		}

		//Every 100 ms: check the accelerometer
		if (tamperPoll) {
			int16_t xyz[3];
			tamperPoll = 0;
			BSP_ACCELERO_AccGetXYZ(xyz);	//mg on each axis

			if (tamper_update(&tamper, xyz)) {
				snprintf(textBuf, sizeof(textBuf), "TAMPER x=%d y=%d z=%d", xyz[0], xyz[1], xyz[2]);
				publishEvent(&client, textBuf, 1);	//urgent
				publishString(&client, topicTamper, "1");
				flashLed2();
				HAL_GPIO_WritePin(LED2_GPIO_Port, LED2_Pin, GPIO_PIN_SET);	//stays on until DISARM
			}
		}

	}
}

void brokerConnect(MQTTClient * client) {
	int32_t ret;
	//Network and MQTT variables
	device_config_t MQTT_Config;
	static unsigned char mqtt_send_buffer[MQTT_SEND_BUFFER_SIZE];
	static unsigned char mqtt_read_buffer[MQTT_READ_BUFFER_SIZE];
	net_ipaddr_t ipAddr;
	net_macaddr_t macAddr;

	//Added
	//bool b_mqtt_connected           = false;
	//const char * connectionString   = NULL;
	//device_config_t * device_config = NULL;
#ifdef USE_MBED_TLS
	conn_sec_t connection_security  = CONN_SEC_UNDEFINED;
	const char * device_cert  = NULL;
	const char * device_key   = NULL;
#endif

	//Initialise MQTT broker structure
	//Fill in this section with MQTT broker credentials from header file
	MQTT_Config.HostName = CloudBroker_HostName;
	MQTT_Config.HostPort = CloudBroker_Port;
	MQTT_Config.ConnSecurity = "0";	//plain TCP connection with no security
	MQTT_Config.MQUserName = CloudBroker_Username;
	MQTT_Config.MQUserPwd = CloudBroker_Password;

	//Initialise WiFi network
	if (net_init(&hnet, NET_IF, (wifi_net_if_init)) != NET_OK) {
	//if (net_init(&hnet, NET_IF, (net_if_init)) != NET_OK) {
		printf("\n\rError");
	}
	else {
		printf("\n\rOK");
	}
	HAL_Delay(500);

	printf("\n\rRetrieving the IP address.");

	if (net_get_ip_address(hnet, &ipAddr) != NET_OK) {
		printf("\n\rError 2");
	}
	else
	{
		switch(ipAddr.ipv) {
			case NET_IP_V4:
				printf("\n\rIP address: %d.%d.%d.%d\n\r", ipAddr.ip[12], ipAddr.ip[13], ipAddr.ip[14], ipAddr.ip[15]);
				break;
			case NET_IP_V6:
			default:
				printf("\n\rError 3");
		}
	}

	if (net_get_mac_address(hnet, &macAddr) == NET_OK) {
		printf("\n\rMac Address: %02x:%02x:%02x:%02x:%02x:%02x\r\n",
	               macAddr.mac[0], macAddr.mac[1], macAddr.mac[2], macAddr.mac[3], macAddr.mac[4], macAddr.mac[5]);
	}

	/*
	* Fetch the epoch time from st.com and use it to set the RTC time
	*/
	if (setRTCTimeDateFromNetwork(true) != TD_OK) {
		printf("Fail setting time\r\n");
	}
	else {
		printf("Time set, Starting RTC\r\n");
		//RTC started with a 1-second wake-up interrupt
		HAL_RTCEx_SetWakeUpTimer_IT(&hrtc, 2047, RTC_WAKEUPCLOCK_RTCCLK_DIV16);
	}
#ifdef USE_MBED_TLS
	printf("Connecting to MQTT Broker Server using TLS\r\n\n");
	//Create network socket
	//ret = net_sock_create(hnet, &socket, NET_PROTO_TCP);
	connection_security = CONN_SEC_SERVERAUTH;
	//ret = net_sock_create(hnet, &socket, (connection_security == CONN_SEC_NONE) ? NET_PROTO_TCP :NET_PROTO_TLS);
	ret = net_sock_create(hnet, &socket, NET_PROTO_TLS);
#else
	printf("Connecting to MQTT Broker Server\r\n\n");
	ret = net_sock_create(hnet, &socket, NET_PROTO_TCP);
#endif
	if (ret != NET_OK)
	{
		printf("\n\rCould not create the socket.\r\n");
		printf("Check MQTT broker configuration settings.\r\n");
		while(1);
	}
	else
	{
#ifdef USE_MBED_TLS
		//ret |= net_sock_setopt(socket, "sock_noblocking", NULL, 0);
        switch(connection_security)
        {
          case CONN_SEC_MUTUALAUTH:
            ret |= ((checkTLSRootCA() != 0) && (checkTLSDeviceConfig() != 0) )
              || (getTLSKeys(&ca_cert, &device_cert, &device_key) != 0);
            ret |= net_sock_setopt(socket, "tls_server_name", (void *) CloudBroker_HostName, strlen(CloudBroker_HostName) + 1);
            ret |= net_sock_setopt(socket, "tls_ca_certs",    (void *) ca_cert,                 strlen(ca_cert) + 1);
            ret |= net_sock_setopt(socket, "tls_dev_cert",    (void *) device_cert,             strlen(device_cert) + 1);
            ret |= net_sock_setopt(socket, "tls_dev_key",     (void *) device_key,              strlen(device_key) + 1);
            break;
          case CONN_SEC_SERVERNOAUTH:
            ret |= net_sock_setopt(socket, "tls_server_noverification", NULL, 0);
            ret |= (checkTLSRootCA() != 0)
              || (getTLSKeys(&ca_cert, NULL, NULL) != 0);
            ret |= net_sock_setopt(socket, "tls_server_name", (void *) CloudBroker_HostName, strlen(CloudBroker_HostName) + 1);
            ret |= net_sock_setopt(socket, "tls_ca_certs",    (void *) ca_cert,                 strlen(ca_cert) + 1);
              break;
          case CONN_SEC_SERVERAUTH:
            ret |= net_sock_setopt(socket, "tls_server_name", (void *) CloudBroker_HostName, strlen(CloudBroker_HostName) + 1);
            ret |= net_sock_setopt(socket, "tls_ca_certs",    (void *) ca_cert,                 strlen(ca_cert) + 1);
            break;
          case CONN_SEC_NONE:
            break;
          default:
            msg_error("Invalid connection security mode. - %d\n", connection_security);
        }
#endif
        ret |= net_sock_setopt(socket, "sock_noblocking", NULL, 0);
        if (ret != NET_OK)
		{
        	printf("Could not retrieve the security connection settings and set the socket options.\n");
        	while(1);
		}
		else {


			ret = net_sock_open(socket, MQTT_Config.HostName, atoi(CloudBroker_Port), 0);
			if (ret != NET_OK)
			{
				printf("\n\rCould not open the socket.");
				while(1);
			}
			else {
#ifdef USE_MBED_TLS
				printf("\r\nTLS connection established to MQTT Broker Server\r\n\n");
#else
				printf("\r\nConnection established to MQTT Broker Server\r\n\n");
#endif
				HAL_Delay(1000);
			}

			network.my_socket = socket;
			network.mqttread = (network_rd);
			network.mqttwrite = (network_wr);

			MQTTClientInit(client, &network, MQTT_CMD_TIMEOUT, mqtt_send_buffer, MQTT_SEND_BUFFER_SIZE,
					mqtt_read_buffer, MQTT_READ_BUFFER_SIZE);

			/* MQTT connect */
			options.clientID.cstring = MQTT_Config.MQClientId;
			options.username.cstring = MQTT_Config.MQUserName;
			options.password.cstring = MQTT_Config.MQUserPwd;

			HAL_Delay(1000);

			printf("Connecting client to MQTT Broker\r\n\n");
			ret = MQTTConnect(client, &options);
			if (ret != 0)
			{
				printf("\n\rMQTTConnect() failed: %ld\n", ret);
				printf("Check MQTT client credential settings.\r\n");
				while(1);
			}
			else
			{
				printf("\n\rClient Connected to MQTT Broker\r\n");
				HAL_Delay(1000);
			}
		}
        HAL_Delay(1000);
	}
}

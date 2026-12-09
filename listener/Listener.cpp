#include "Listener.hpp"

#include <algorithm>
#include <charconv>
#include <cctype>
#include <optional>
#include <stdexcept>

#ifdef __linux__
#include <unistd.h>
#elif _WIN32
#include <Windows.h>

#define INFO_BUFFER_SIZE 32767
#define  ENV_VAR_STRING_COUNT  (sizeof(envVarStrings)/sizeof(TCHAR*))

#endif

// XOR encrypted at compile time, so don't appear in string
constexpr std::string_view _KeyTraficEncryption_ = "dfsdgferhzdzxczevre5595485sdg";
constexpr std::string_view mainKeyConfig = ".CRT$XCL";

// compile time encryption
constexpr std::array<char, 29> _EncryptedKeyTraficEncryption_ = compileTimeXOR<29, 8>(_KeyTraficEncryption_, mainKeyConfig);

namespace
{
bool parseListenerMetadata(const std::string& listenerMetadata, std::string& type, std::string& param1, std::string& param2)
{
        nlohmann::json parsed = nlohmann::json::parse(listenerMetadata, nullptr, false);
        if(parsed.is_discarded() || !parsed.is_object())
                return false;

        auto typeIt = parsed.find("1");
        auto param1It = parsed.find("2");
        auto param2It = parsed.find("3");
        if(typeIt == parsed.end() || param1It == parsed.end() || param2It == parsed.end())
                return false;
        if(!typeIt->is_string() || !param1It->is_string() || !param2It->is_string())
                return false;

        type = typeIt->get<std::string>();
        param1 = param1It->get<std::string>();
        param2 = param2It->get<std::string>();
        if (param1.empty() || param2.empty())
                return false;
        if (type == ListenerSmbType)
                return true;
        if (type != ListenerTcpType)
                return false;
        int port = 0;
        const auto [end, error] = std::from_chars(param2.data(), param2.data() + param2.size(), port);
        return error == std::errc{} && end == param2.data() + param2.size()
                && port >= 1 && port <= 65535;
}

bool extractListenerReport(const C2Message& c2Message, bool allowLegacySwap, std::string& listenerHash, std::string& type, std::string& param1, std::string& param2)
{
        listenerHash = c2Message.returnvalue();
        if(parseListenerMetadata(c2Message.data(), type, param1, param2))
                return !listenerHash.empty();

        if(!allowLegacySwap)
                return false;

        listenerHash = c2Message.data();
        return parseListenerMetadata(c2Message.returnvalue(), type, param1, param2)
                && !listenerHash.empty();
}
}

#ifdef BUILD_TEAMSERVER
namespace
{
spdlog::level::level_enum levelFromString(const std::string& levelStr, spdlog::level::level_enum fallback)
{
        std::string lowered = levelStr;
        std::transform(lowered.begin(), lowered.end(), lowered.begin(), [](unsigned char c)
        {
                return static_cast<char>(std::tolower(c));
        });

        if(lowered == "trace")
                return spdlog::level::trace;
        if(lowered == "debug")
                return spdlog::level::debug;
        if(lowered == "info")
                return spdlog::level::info;
        if(lowered == "warning" || lowered == "warn")
                return spdlog::level::warn;
        if(lowered == "error")
                return spdlog::level::err;
        if(lowered == "fatal" || lowered == "critical")
                return spdlog::level::critical;

        return fallback;
}
}

spdlog::level::level_enum Listener::resolveLogLevel(const nlohmann::json& globalConfig,
                                                    const nlohmann::json* listenerConfig,
                                                    spdlog::level::level_enum fallback)
{
        auto readLevel = [](const nlohmann::json& cfg) -> std::optional<std::string>
        {
                auto it = cfg.find("LogLevel");
                if(it != cfg.end() && it->is_string())
                        return it->get<std::string>();
                return std::nullopt;
        };

        if(listenerConfig)
        {
                if(auto level = readLevel(*listenerConfig))
                        return levelFromString(*level, fallback);
        }

        if(auto level = readLevel(globalConfig))
                return levelFromString(*level, fallback);

        return fallback;
}
#endif


Listener::Listener(const std::string& param1, const std::string& param2, const std::string& type)
{    
    m_param1 = param1;
    m_param2 = param2;
    m_type = type;
    m_isPrimary = false;

    // m_listenerHash is now composed of a UUID and information related to the machine and the listener
#ifdef __linux__

    char hostname[2048];
    gethostname(hostname, 2048);
    m_hostname = hostname;

#elif _WIN32

    TCHAR  infoBuf[INFO_BUFFER_SIZE];
    DWORD  bufCharCount = INFO_BUFFER_SIZE;

    // Get and display the name of the computer.
    m_hostname = "unknown";
    if( GetComputerName( infoBuf, &bufCharCount ) )
        m_hostname = infoBuf;

#endif
    // TODO take from config ???
    // decrypt key
    std::string keyDecrypted(std::begin(_EncryptedKeyTraficEncryption_), std::end(_EncryptedKeyTraficEncryption_));
    std::string key(mainKeyConfig);
    XOR(keyDecrypted, key);

        m_key=keyDecrypted;
}


const std::string & Listener::getParam1() const
{
    return m_param1;
}


const std::string & Listener::getParam2() const
{
    return m_param2;
}


const std::string & Listener::getType() const
{
    return m_type;
}


const std::string & Listener::getListenerHash() const
{
    return m_listenerHash;
}


std::size_t Listener::getNumberOfSession() const
{
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_sessions.size();
}

std::vector<std::shared_ptr<Session>> Listener::getSessionsSnapshot() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_sessions;
}

std::size_t Listener::pruneStoppedSessions()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const std::size_t before = m_sessions.size();
    m_sessions.erase(std::remove_if(m_sessions.begin(), m_sessions.end(),
        [](const std::shared_ptr<Session>& session)
        {
            return session->canPruneStopped();
        }), m_sessions.end());
    m_socksSessions.erase(std::remove_if(m_socksSessions.begin(), m_socksSessions.end(),
        [&](const std::shared_ptr<SocksSession>& socks)
        {
            return std::none_of(m_sessions.begin(), m_sessions.end(),
                [&](const std::shared_ptr<Session>& session)
                {
                    return session->getBeaconHash() == socks->getBeaconHash() &&
                           session->getListenerHash() == socks->getListenerHash();
                });
        }), m_socksSessions.end());
    return before - m_sessions.size();
}


std::shared_ptr<Session> Listener::getSessionPtr(int idxSession)
{
    std::lock_guard<std::mutex> lock(m_mutex);

    if(idxSession<m_sessions.size())
    {
        std::shared_ptr<Session> ptr = m_sessions[idxSession];
        return ptr;
    }
    else 
        return nullptr;
}


std::shared_ptr<Session> Listener::getSessionPtr(const std::string& beaconHash, const std::string& listenerHash)
{
    std::lock_guard<std::mutex> lock(m_mutex);


        for(std::size_t idxSession=0; idxSession<m_sessions.size(); idxSession++)
    {
        if (beaconHash == m_sessions[idxSession]->getBeaconHash() && listenerHash == m_sessions[idxSession]->getListenerHash())
        {
            std::shared_ptr<Session> ptr = m_sessions[idxSession];
            return ptr;
        }
    }
    return nullptr;
}


bool Listener::isSessionExist(const std::string& beaconHash, const std::string& listenerHash)
{
    std::lock_guard<std::mutex> lock(m_mutex);

        bool sessionExist = false;
        for(auto it = m_sessions.begin() ; it != m_sessions.end(); ++it )
        {
                if (beaconHash == (*it)->getBeaconHash() && listenerHash == (*it)->getListenerHash())
                {
                        sessionExist=true;
                        break;
                }
        }
        return sessionExist;
}

bool Listener::updateSessionProofOfLife(const std::string& beaconHash, std::string& lastProofOfLife)
{
    std::lock_guard<std::mutex> lock(m_mutex);

        bool sessionExist = false;
        for(auto it = m_sessions.begin() ; it != m_sessions.end(); ++it )
        {
                if (beaconHash == (*it)->getBeaconHash())
                {
                        sessionExist=true;
                        (*it)->updatePoofOfLife(lastProofOfLife);
                        break;
                }
        }
        return sessionExist;
}


// Adds a listener to an existing session based on the beacon's hash.
// Returns true if the session was found and the listener was added, false otherwise.
bool Listener::addSessionListener(const std::string& beaconHash, const std::string& listenerHash, const std::string& type, const std::string& param1, const std::string& param2)
{
    // Ensure thread-safe access to the sessions list.
    std::lock_guard<std::mutex> lock(m_mutex);

        bool sessionExist = false;
        bool listenerAdded = false;

        // Iterate through all active sessions to find the one matching the given beacon hash.
        for(auto it = m_sessions.begin() ; it != m_sessions.end(); ++it )
        {
                if (beaconHash == (*it)->getBeaconHash())
                {
                        sessionExist=true;

                        // Add the listener to the matching session if it doesn't already exist.
                        listenerAdded = (*it)->addListener(listenerHash, type, param1, param2);
#ifdef BUILD_TEAMSERVER
                        if(listenerAdded && m_logger)
                                m_logger->info("Listener {} registered child listener {} ({})", beaconHash, listenerHash, type);
#endif
                        break;
                }
        }

#ifdef BUILD_TEAMSERVER
        if(!sessionExist && m_logger)
                m_logger->warn("Unable to register listener {} for beacon {} - session not found", listenerHash, beaconHash);
#endif

        // Return true only when the session was updated with a new child listener.
        return sessionExist && listenerAdded;
}

bool Listener::addSessionListener(const std::string& beaconHash, const std::string& parentListenerHash,
                                  const std::string& listenerHash, const std::string& type,
                                  const std::string& param1, const std::string& param2)
{
    auto session = getSessionPtr(beaconHash, parentListenerHash);
    return session && session->addListener(listenerHash, type, param1, param2);
}


bool Listener::rmSessionListener(const std::string& beaconHash, const std::string& listenerHash)
{
    std::lock_guard<std::mutex> lock(m_mutex);

        bool sessionExist = false;
        for(auto it = m_sessions.begin() ; it != m_sessions.end(); ++it )
        {
                if (beaconHash == (*it)->getBeaconHash())
                {
                        sessionExist=true;
                        (*it)->rmListener(listenerHash);
#ifdef BUILD_TEAMSERVER
                        if(m_logger)
                                m_logger->info("Removed listener {} from beacon {}", listenerHash, beaconHash);
#endif
                        break;
                }
        }
#ifdef BUILD_TEAMSERVER
        if(!sessionExist && m_logger)
                m_logger->warn("Unable to remove listener {} for beacon {} - session not found", listenerHash, beaconHash);
#endif
        return sessionExist;
}

bool Listener::rmSessionListener(const std::string& beaconHash, const std::string& parentListenerHash,
                                 const std::string& listenerHash)
{
    auto session = getSessionPtr(beaconHash, parentListenerHash);
    return session && session->rmListener(listenerHash);
}


std::vector<SessionListener> Listener::getSessionListenerInfos()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<SessionListener> sessionListenerList;
    for(auto it = m_sessions.begin() ; it != m_sessions.end(); ++it )
    {
        if(!(*it)->isSessionKilled())
        {
            const auto listeners = (*it)->getListener();
            sessionListenerList.insert(sessionListenerList.end(), listeners.begin(), listeners.end());
        }
    }
    return sessionListenerList;
}


bool Listener::markSessionKilled(const std::string& beaconHash)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::shared_ptr<Session> match;
    for (const auto& session : m_sessions)
    {
        if (beaconHash == session->getBeaconHash())
        {
            if (match)
                return false;
            match = session;
        }
    }
    if (match)
    {
        match->setSessionKilled();
#ifdef BUILD_TEAMSERVER
        if(m_logger)
            m_logger->info("Marked session for beacon {} as terminated", beaconHash);
#endif
        return true;
    }
    return false;
}

bool Listener::markSessionKilled(const std::string& beaconHash, const std::string& listenerHash)
{
    auto session = getSessionPtr(beaconHash, listenerHash);
    if (!session)
        return false;
    session->setSessionKilled();
    return true;
}


bool Listener::queueTask(const std::string& beaconHash, const C2Message& c2Message)
{
    return addTask(c2Message, beaconHash);
}

bool Listener::queueTask(const std::string& beaconHash, const std::string& listenerHash, const C2Message& c2Message)
{
    auto session = getSessionPtr(beaconHash, listenerHash);
    return session && session->queueCommandTask(c2Message);
}


bool Listener::addTask(const C2Message& task, const std::string& beaconHash)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::shared_ptr<Session> match;
    for (const auto& session : m_sessions)
    {
        if (beaconHash == session->getBeaconHash())
        {
            if (match)
                return false;
            match = session;
        }
    }
    if (match && match->addTask(task) >= 0)
    {
#ifdef BUILD_TEAMSERVER
        if(m_logger && m_logger->should_log(spdlog::level::debug))
            m_logger->debug("Queued task for beacon {}", beaconHash);
#endif
        return true;
    }
#ifdef BUILD_TEAMSERVER
        if(m_logger)
                m_logger->warn("Failed to queue task for beacon {} - session not found", beaconHash);
#endif
        return false;
}

bool Listener::queueTaskIfSessionAlive(const std::string& beaconHash, const std::string& listenerHash, const C2Message& task)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto& session : m_sessions)
    {
        if (session->getBeaconHash() == beaconHash && session->getListenerHash() == listenerHash)
        {
            return session->queueCommandTask(task);
        }
    }
    return false;
}

bool Listener::queueStopTaskIfSessionAlive(const std::string& beaconHash, const std::string& listenerHash, const C2Message& task)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto& session : m_sessions)
    {
        if (session->getBeaconHash() == beaconHash && session->getListenerHash() == listenerHash)
        {
            return session->queueStopTask(task);
        }
    }
    return false;
}


C2Message Listener::getTask(const std::string& beaconHash)
{
    C2Message task;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::shared_ptr<Session> match;
        for (const auto& session : m_sessions)
        {
            if (beaconHash == session->getBeaconHash())
            {
                if (match)
                    return C2Message();
                match = session;
            }
        }
        if (match) task = match->getTask();
    }
    if (!task.uuid().empty()) notifyTaskQueueObserver(task.uuid(), false);
    return task;
}

C2Message Listener::getTask(const std::string& beaconHash, const std::string& listenerHash)
{
    auto session = getSessionPtr(beaconHash, listenerHash);
    C2Message task = session ? session->getTask() : C2Message();
    if (!task.uuid().empty()) notifyTaskQueueObserver(task.uuid(), false);
    return task;
}

void Listener::setTaskQueueObserver(TaskQueueObserver observer)
{
    std::lock_guard<std::mutex> lock(m_taskObserverMutex);
    m_taskQueueObserver = std::move(observer);
}

void Listener::notifyTaskQueueObserver(const std::string& commandId, bool inServerQueue)
{
    TaskQueueObserver observer;
    {
        std::lock_guard<std::mutex> lock(m_taskObserverMutex);
        observer = m_taskQueueObserver;
    }
    if (!observer) return;
    try { observer(commandId, inServerQueue); }
    catch (const std::exception& error)
    {
#ifdef BUILD_TEAMSERVER
        if (m_logger) m_logger->warn("Task queue observer failed for {}: {}", commandId, error.what());
#endif
    }
    catch (...)
    {
#ifdef BUILD_TEAMSERVER
        if (m_logger) m_logger->warn("Task queue observer failed for {}", commandId);
#endif
    }
}


bool Listener::addTaskResult(const C2Message& taskResult, const std::string& beaconHash)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::shared_ptr<Session> match;
    for (const auto& session : m_sessions)
    {
        if (beaconHash == session->getBeaconHash())
        {
            if (match)
                return false;
            match = session;
        }
    }
    if (match && match->addTaskResult(taskResult) >= 0)
    {
#ifdef BUILD_TEAMSERVER
        if(m_logger)
            m_logger->info("Received task result for beacon {}", beaconHash);
#endif
        return true;
    }
#ifdef BUILD_TEAMSERVER
        if(m_logger)
                m_logger->warn("Failed to add task result for beacon {} - session not found", beaconHash);
#endif
        return false;
}

bool Listener::addTaskResult(const C2Message& taskResult, const std::string& beaconHash,
                             const std::string& listenerHash)
{
    auto session = getSessionPtr(beaconHash, listenerHash);
    return session && session->addTaskResult(taskResult) >= 0;
}


C2Message Listener::getTaskResult(const std::string& beaconHash)
{
    std::lock_guard<std::mutex> lock(m_mutex);

        C2Message output;
        for(auto it = m_sessions.begin() ; it != m_sessions.end(); ++it )
        {
                if (beaconHash == (*it)->getBeaconHash())
                {
                        output = (*it)->getTaskResult();
                        break;
                }
        }

        return output;
}

C2Message Listener::getTaskResult(const std::string& beaconHash, const std::string& listenerHash)
{
    auto session = getSessionPtr(beaconHash, listenerHash);
    return session ? session->getTaskResult() : C2Message();
}


bool Listener::isSocksSessionExist(const std::string& beaconHash, const std::string& listenerHash)
{
    std::lock_guard<std::mutex> lock(m_mutex);

        bool isSessionExist = false;
        for(auto it = m_socksSessions.begin() ; it != m_socksSessions.end(); ++it )
        {
                if (beaconHash == (*it)->getBeaconHash() && listenerHash == (*it)->getListenerHash())
                {
                        isSessionExist=true;
                        break;
                }
        }
        return isSessionExist;
}


bool Listener::addSocksTaskResult(const C2Message& taskResult, const std::string& beaconHash,
                                  const std::string& listenerHash)
{
    std::lock_guard<std::mutex> lock(m_mutex);

        bool sessionExist = false;
        for(auto it = m_socksSessions.begin() ; it != m_socksSessions.end(); ++it )
        {
		if (beaconHash == (*it)->getBeaconHash() && listenerHash == (*it)->getListenerHash())
                {
                        sessionExist=true;
                        (*it)->addTaskResult(taskResult);
#ifdef BUILD_TEAMSERVER
                        if(m_logger && m_logger->should_log(spdlog::level::debug))
                                m_logger->debug("Queued socks task result for beacon {}", beaconHash);
#endif
                        break;
                }
        }
#ifdef BUILD_TEAMSERVER
        if(!sessionExist && m_logger)
                m_logger->warn("Failed to queue socks task result for beacon {} - session not found", beaconHash);
#endif
        return sessionExist;
}


C2Message Listener::getSocksTaskResult(const std::string& beaconHash, const std::string& listenerHash)
{
    std::lock_guard<std::mutex> lock(m_mutex);

        C2Message output;
        for(auto it = m_socksSessions.begin() ; it != m_socksSessions.end(); ++it )
        {
		if (beaconHash == (*it)->getBeaconHash() && listenerHash == (*it)->getListenerHash())
                {
                        output = (*it)->getTaskResult();
                        break;
                }
        }

        return output;
}


void Listener::clearSocksSession(const std::string& beaconHash, const std::string& listenerHash)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_socksSessions.erase(
        std::remove_if(m_socksSessions.begin(), m_socksSessions.end(),
            [&](const std::shared_ptr<SocksSession>& session)
            {
                return session->getBeaconHash() == beaconHash &&
                       session->getListenerHash() == listenerHash;
            }),
        m_socksSessions.end());
}


// Main function of the listener
// input is the message send by the beacon to the listener
// output is the message send by listener to the beacon
bool Listener::handleMessages(const std::string& input, std::string& output,
                              std::vector<PendingTask>* dequeuedTasks)
{
    if (m_key.empty() || input.size() > MaxC2EnvelopeSize * 2U)
        throw std::invalid_argument("invalid transport envelope");

    std::string data;
    try
    {
        data = base64_decode(input);
    }
    catch (...)
    {
        throw std::invalid_argument("invalid transport envelope");
    }
    if (!XOR(data, m_key))
        throw std::invalid_argument("invalid transport key");

    // Mutli Sessions, Multi messages
    MultiBundleC2Message multiBundleC2Message;
    if (!multiBundleC2Message.ParseFromArray(data.data(), static_cast<int>(data.size())))
        throw std::invalid_argument("invalid C2 envelope");

    //
    // 1) Handle messages comming from beacons
    //
    // Create taksResult to be display by the TeamServer
    for (int k = 0; k < multiBundleC2Message.bundlec2messages_size(); k++) 
    {
        // For each session (direct session and childs)
        BundleC2Message* bundleC2Message = multiBundleC2Message.bundlec2messages(k);

        // Sessions are unique and created from the pair beaconHash / first listenerHash handling the request
        // If listenerHash is already filled it means that the session was already handled by an other listener befor this one
        std::string beaconHash = bundleC2Message->beaconhash();
        std::string listenerhash = bundleC2Message->listenerhash();
        if(listenerhash.empty())
            listenerhash = getListenerHash();
        bundleC2Message->set_listenerhash(listenerhash);

        if(beaconHash.size()!=SizeBeaconHash)
            continue;

        const bool routedFailureOnly = bundleC2Message->lastProofOfLife().empty() &&
            bundleC2Message->c2messages_size() > 0 &&
            [&]()
            {
                for (int j = 0; j < bundleC2Message->c2messages_size(); ++j)
                {
                    const auto& result = bundleC2Message->c2messages(j);
                    if (result.data() != RouteFailureReportTag || result.errorCode() <= 0)
                        return false;
                }
                return true;
            }();

        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto sessionIt = std::find_if(m_sessions.begin(), m_sessions.end(),
                [&](const std::shared_ptr<Session>& session)
                {
                    return session->getBeaconHash() == beaconHash && session->getListenerHash() == listenerhash;
                });
            if (sessionIt == m_sessions.end())
            {
                if (routedFailureOnly)
                    continue;
                auto session = std::make_shared<Session>(listenerhash, beaconHash,
                    bundleC2Message->hostname(), bundleC2Message->username(),
                    bundleC2Message->arch(), bundleC2Message->privilege(), bundleC2Message->os());
                session->setInternalIps(bundleC2Message->internalIps());
                session->setProcessId(bundleC2Message->processId());
                session->setAdditionalInformation(bundleC2Message->additionalInformation());
                m_sessions.push_back(std::move(session));
                if (bundleC2Message->lastProofOfLife() == "-1")
                    m_sessions.back()->setSessionKilled();
#ifdef BUILD_TEAMSERVER
                if (m_logger)
                    m_logger->info("Registering new session for beacon {} handled by listener {}", beaconHash, listenerhash);
#endif
            }
            else
            {
                if (bundleC2Message->lastProofOfLife() == "-1")
                    (*sessionIt)->setSessionKilled();
                else if (!routedFailureOnly &&
                         !(*sessionIt)->updateProofOfLife(bundleC2Message->lastProofOfLife()))
                    throw std::invalid_argument("invalid proof of life");
            }
        }

        // For each message in this session
        for (int j = 0; j < bundleC2Message->c2messages_size(); j++) 
        {
            const C2Message& c2Message = bundleC2Message->c2messages(j);

		if (c2Message.instruction() != ListenerPollCmd &&
		    c2Message.instruction() != HttpExchangeCmd &&
		    (c2Message.instruction() != Socks5Cmd || !m_isPrimary))
                if (!addTaskResult(c2Message, beaconHash, listenerhash))
                    throw std::runtime_error("session result queue is full");

            // Handle instruction that have impact on this Listener
            // Here if a beacon is terminated, we need to remove the list of sessions associeted with it.
            if(c2Message.instruction()==EndCmd && c2Message.errorCode()==0 &&
               c2Message.returnvalue()==CmdStatusSuccess)
            {
                markSessionKilled(beaconHash, listenerhash);
                
                                std::size_t nbSession = getNumberOfSession();
                                for(std::size_t kk=0; kk<nbSession; kk++)
                                {
                                        std::shared_ptr<Session> sessions = getSessionPtr(kk);
                                        std::vector<SessionListener> sessionListenerList;
                                        sessionListenerList = sessions->getListener();
                                        for (std::size_t j = 0; j < sessionListenerList.size(); j++)
                                        {
                                                rmSessionListener(beaconHash, listenerhash, sessionListenerList[j].getListenerHash());
                                        }
                                }
            }    
            // Handle socks5 messages
            // Check if the listener is primary - meaning launched by the teamserver. Otherwise don't do this and just relay the task to the next listener
		else if(c2Message.instruction()==Socks5Cmd && m_isPrimary &&
		        c2Message.cmd()!=StopSocksCmd)
            {
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    auto socksIt = std::find_if(m_socksSessions.begin(), m_socksSessions.end(),
                        [&](const std::shared_ptr<SocksSession>& session)
                        {
                            return session->getBeaconHash() == beaconHash && session->getListenerHash() == listenerhash;
                        });
                    if (socksIt == m_socksSessions.end())
                    {
                        m_socksSessions.push_back(std::make_shared<SocksSession>(listenerhash, beaconHash));
#ifdef BUILD_TEAMSERVER
                        if(m_logger)
                            m_logger->info("Created socks session for beacon {} via listener {}", beaconHash, listenerhash);
#endif
                    }
                }

			addSocksTaskResult(c2Message, beaconHash, listenerhash);
            }
            // Handle return instruction sent to beacon to start/stop listeners
            else if(c2Message.instruction()==ListenerCmd)
            {
                std::string cmd = c2Message.cmd();
                std::vector<std::string> splitedCmd;
                std::string delimiter = " ";
                splitList(cmd, delimiter, splitedCmd);

                if (splitedCmd.empty())
                    continue;

                if(splitedCmd[0]==StartCmd)
                {
                    std::string listenerHash;
                    std::string type;
                    std::string param1;
                    std::string param2;

                    if(extractListenerReport(c2Message, false, listenerHash, type, param1, param2))
                        addSessionListener(beaconHash, listenerhash, listenerHash, type, param1, param2);
                    else
                        continue;
                }
                else if(splitedCmd[0]==StopCmd)
                {
                    rmSessionListener(beaconHash, listenerhash, c2Message.returnvalue());
                }
            }
            // Handle proof of life of listeners
            else if(c2Message.instruction()==ListenerPollCmd)
            {                    
                std::string listenerHash;
                std::string type;
                std::string param1;
                std::string param2;

                if(extractListenerReport(c2Message, true, listenerHash, type, param1, param2))
                    addSessionListener(beaconHash, listenerhash, listenerHash, type, param1, param2);
                else
                    continue;
            }
        }
        
    }

    //
    // 2) Handle commands to send to Beacons
    //
    // For every beacons contacting the listener, check if their are tasks to be sent and create a message to send it
    bool isTaskToSend=false;
    MultiBundleC2Message multiBundleC2MessageRet;
    for (int k = 0; k < multiBundleC2Message.bundlec2messages_size(); k++) 
    {
        BundleC2Message* bundleC2Message = multiBundleC2Message.bundlec2messages(k);

        // Sessions are unique and created from the pair beaconHash / listenerHash
        // If listenerHash is already filled it means that the session was already handled by other listener befor this one
        std::string beaconHash = bundleC2Message->beaconhash();
        std::string listenerHash = bundleC2Message->listenerhash();
        if (listenerHash.empty())
            listenerHash = getListenerHash();
        if(beaconHash.size()!=SizeBeaconHash)
            continue;
        
        // Look for tasks in the queue for the this beacon
        C2Message c2Message = getTask(beaconHash, listenerHash);
        if(!c2Message.instruction().empty())
        {
            isTaskToSend=true;
            BundleC2Message *bundleC2Message = multiBundleC2MessageRet.add_bundlec2messages();
            bundleC2Message->set_beaconhash(beaconHash);
            bundleC2Message->set_listenerhash(listenerHash);


            while(!c2Message.instruction().empty())
            {
                if (dequeuedTasks)
                    dequeuedTasks->push_back({{beaconHash, listenerHash}, c2Message});
                C2Message *addedC2MessageRet = bundleC2Message->add_c2messages();
                addedC2MessageRet->CopyFrom(c2Message);
                c2Message = getTask(beaconHash, listenerHash);
            }    
        }
        
    }

    data="";
    if (!multiBundleC2MessageRet.SerializeToString(&data))
        throw std::runtime_error("unable to serialize C2 envelope");

    if (!XOR(data, m_key))
        throw std::runtime_error("invalid transport key");
    output = base64_encode(data);

    return isTaskToSend;
}

void Listener::restoreTasks(const std::vector<PendingTask>& tasks)
{
    std::vector<std::string> restoredIds;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto task = tasks.rbegin(); task != tasks.rend(); ++task)
        {
            auto session = std::find_if(m_sessions.begin(), m_sessions.end(),
                [&](const auto& candidate) {
                    return candidate->getBeaconHash() == task->route.beaconHash &&
                           candidate->getListenerHash() == task->route.listenerHash;
                });
            if (session != m_sessions.end() && (*session)->prependTask(task->message)
                && !task->message.uuid().empty())
                restoredIds.push_back(task->message.uuid());
        }
    }
    for (const auto& id : restoredIds) notifyTaskQueueObserver(id, true);
}

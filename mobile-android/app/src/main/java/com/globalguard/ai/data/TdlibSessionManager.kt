package com.globalguard.ai.data

import android.content.Context
import android.os.Build
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import org.drinkless.tdlib.Client
import org.drinkless.tdlib.TdApi
import java.io.File
import kotlin.coroutines.resume

enum class TdlibAuthStatus {
    DISCONNECTED,
    CONNECTING,
    WAIT_PHONE,
    WAIT_CODE,
    WAIT_PASSWORD,
    READY,
    ERROR
}

data class TdlibChatSummary(
    val chatId: Long,
    val title: String,
    val typeLabel: String,
    val isChannelOrGroup: Boolean
)

data class TdlibSessionUiState(
    val status: TdlibAuthStatus = TdlibAuthStatus.DISCONNECTED,
    val accountLabel: String = "",
    val passwordHint: String = "",
    val errorMessage: String? = null,
    val chats: List<TdlibChatSummary> = emptyList(),
    val loadingChats: Boolean = false
)

/**
 * Real native TDLib (libtdjni.so) MTProto session manager.
 * Runs strictly on-device (Privacy-by-Design): session DB, API keys, and auth codes
 * never leave the user's Android device.
 */
class TdlibSessionManager(context: Context) {

    private val appContext = context.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _state = MutableStateFlow(TdlibSessionUiState())
    val state: StateFlow<TdlibSessionUiState> = _state.asStateFlow()

    @Volatile
    private var client: Client? = null
    @Volatile
    private var activeConfig: TdlibLocalConfig? = null
    @Volatile
    private var phoneSentForSession = false

    fun connect(config: TdlibLocalConfig) {
        if (!config.isConfigured) {
            _state.update {
                it.copy(
                    status = TdlibAuthStatus.ERROR,
                    errorMessage = "Укажите корректные API ID (цифры) и API Hash с my.telegram.org"
                )
            }
            return
        }

        activeConfig = config
        phoneSentForSession = false
        _state.update { it.copy(status = TdlibAuthStatus.CONNECTING, errorMessage = null) }

        scope.launch {
            runCatching {
                runCatching { Client.execute(TdApi.SetLogVerbosityLevel(1)) }
                val existing = client
                if (existing != null) {
                    // Re-check current authorization state if client already exists
                    existing.send(TdApi.GetAuthorizationState()) { obj ->
                        if (obj is TdApi.AuthorizationState) {
                            handleAuthState(obj)
                        }
                    }
                } else {
                    client = Client.create(
                        { obj -> handleUpdate(obj) },
                        { err ->
                            Log.w(TAG, "TDLib update error: ${err.message}")
                            _state.update { it.copy(errorMessage = err.message) }
                        },
                        { err ->
                            Log.w(TAG, "TDLib default error: ${err.message}")
                            _state.update { it.copy(errorMessage = err.message) }
                        }
                    )
                }
            }.onFailure { err ->
                Log.e(TAG, "Failed to start TDLib client", err)
                _state.update {
                    it.copy(
                        status = TdlibAuthStatus.ERROR,
                        errorMessage = "Ошибка запуска TDLib: ${err.message}"
                    )
                }
            }
        }
    }

    private fun handleUpdate(obj: TdApi.Object) {
        when (obj) {
            is TdApi.UpdateAuthorizationState -> handleAuthState(obj.authorizationState)
        }
    }

    private fun handleAuthState(authState: TdApi.AuthorizationState) {
        when (authState) {
            is TdApi.AuthorizationStateWaitTdlibParameters -> {
                val cfg = activeConfig ?: return
                val dbDir = File(appContext.filesDir, "tdlib_db").apply { mkdirs() }.absolutePath
                val filesDir = File(appContext.filesDir, "tdlib_files").apply { mkdirs() }.absolutePath
                val params = TdApi.SetTdlibParameters(
                    false,
                    dbDir,
                    filesDir,
                    ByteArray(0),
                    true,
                    true,
                    true,
                    false,
                    cfg.apiId.trim().toInt(),
                    cfg.apiHash.trim(),
                    "ru",
                    Build.MODEL ?: "Android",
                    Build.VERSION.RELEASE ?: "13",
                    "1.1.0"
                )
                client?.send(params) { res ->
                    if (res is TdApi.Error) {
                        _state.update {
                            it.copy(
                                status = TdlibAuthStatus.ERROR,
                                errorMessage = "TDLib params error: ${res.message}"
                            )
                        }
                    }
                }
            }

            is TdApi.AuthorizationStateWaitPhoneNumber -> {
                _state.update { it.copy(status = TdlibAuthStatus.WAIT_PHONE, errorMessage = null) }
                val phone = activeConfig?.phoneNumber?.trim().orEmpty()
                if (phone.length >= 8 && !phoneSentForSession) {
                    phoneSentForSession = true
                    submitPhone(phone)
                }
            }

            is TdApi.AuthorizationStateWaitCode -> {
                _state.update { it.copy(status = TdlibAuthStatus.WAIT_CODE, errorMessage = null) }
            }

            is TdApi.AuthorizationStateWaitPassword -> {
                _state.update {
                    it.copy(
                        status = TdlibAuthStatus.WAIT_PASSWORD,
                        passwordHint = authState.passwordHint.orEmpty(),
                        errorMessage = null
                    )
                }
            }

            is TdApi.AuthorizationStateReady -> {
                _state.update { it.copy(status = TdlibAuthStatus.READY, errorMessage = null) }
                scope.launch {
                    fetchAccountProfile()
                    loadChats()
                }
            }

            is TdApi.AuthorizationStateLoggingOut -> {
                _state.update { it.copy(status = TdlibAuthStatus.CONNECTING, chats = emptyList()) }
            }

            is TdApi.AuthorizationStateClosing,
            is TdApi.AuthorizationStateClosed -> {
                client = null
                phoneSentForSession = false
                _state.update {
                    TdlibSessionUiState(status = TdlibAuthStatus.DISCONNECTED)
                }
            }
        }
    }

    fun submitPhone(phone: String) {
        val cleaned = phone.trim()
        if (cleaned.length < 7) {
            _state.update { it.copy(errorMessage = "Введите номер телефона в международном формате (+7...)") }
            return
        }
        _state.update { it.copy(errorMessage = null) }
        client?.send(TdApi.SetAuthenticationPhoneNumber(cleaned, null)) { res ->
            if (res is TdApi.Error) {
                phoneSentForSession = false
                _state.update { it.copy(errorMessage = "Telegram: ${res.message}") }
            }
        }
    }

    fun submitAuthCode(code: String) {
        val cleaned = code.trim()
        if (cleaned.isEmpty()) return
        _state.update { it.copy(errorMessage = null) }
        client?.send(TdApi.CheckAuthenticationCode(cleaned)) { res ->
            if (res is TdApi.Error) {
                _state.update { it.copy(errorMessage = "Неверный код: ${res.message}") }
            }
        }
    }

    fun submitPassword(password: String) {
        if (password.isEmpty()) return
        _state.update { it.copy(errorMessage = null) }
        client?.send(TdApi.CheckAuthenticationPassword(password)) { res ->
            if (res is TdApi.Error) {
                _state.update { it.copy(errorMessage = "Ошибка 2FA: ${res.message}") }
            }
        }
    }

    fun logout() {
        val c = client
        if (c == null) {
            _state.value = TdlibSessionUiState(status = TdlibAuthStatus.DISCONNECTED)
            return
        }
        c.send(TdApi.LogOut()) { res ->
            if (res is TdApi.Error) {
                _state.update { it.copy(errorMessage = "Ошибка выхода: ${res.message}") }
            }
        }
    }

    private suspend fun fetchAccountProfile() {
        val me = sendAsync(TdApi.GetMe())
        if (me is TdApi.User) {
            val fullName = listOf(me.firstName, me.lastName)
                .filter { !it.isNullOrBlank() }
                .joinToString(" ")
            val username = me.usernames?.editableUsername?.takeIf { it.isNotBlank() }
            val label = if (username != null) "$fullName (@$username)" else fullName.ifBlank { "Telegram User" }
            _state.update { it.copy(accountLabel = label) }
        }
    }

    fun loadChats() {
        if (_state.value.status != TdlibAuthStatus.READY) return
        scope.launch {
            _state.update { it.copy(loadingChats = true, errorMessage = null) }
            runCatching {
                // Ask TDLib to fetch chats from Telegram servers (404 means all loaded)
                sendAsync(TdApi.LoadChats(TdApi.ChatListMain(), 40))
                val chatsObj = sendAsync(TdApi.GetChats(TdApi.ChatListMain(), 40))
                val chatIds = (chatsObj as? TdApi.Chats)?.chatIds ?: LongArray(0)
                val summaries = mutableListOf<TdlibChatSummary>()
                for (chatId in chatIds) {
                    val chat = sendAsync(TdApi.GetChat(chatId)) as? TdApi.Chat ?: continue
                    val (typeLabel, isChannelOrGroup) = when (val t = chat.type) {
                        is TdApi.ChatTypeSupergroup -> {
                            if (t.isChannel) "Канал" to true else "Группа" to true
                        }
                        is TdApi.ChatTypeBasicGroup -> "Группа" to true
                        else -> "Чат" to false
                    }
                    summaries.add(
                        TdlibChatSummary(
                            chatId = chat.id,
                            title = chat.title.ifBlank { "Без названия" },
                            typeLabel = typeLabel,
                            isChannelOrGroup = isChannelOrGroup
                        )
                    )
                }
                // Show channels & groups first for security inspection
                val sorted = summaries.sortedByDescending { it.isChannelOrGroup }
                _state.update { it.copy(chats = sorted, loadingChats = false) }
            }.onFailure { err ->
                _state.update { it.copy(loadingChats = false, errorMessage = "Ошибка загрузки чатов: ${err.message}") }
            }
        }
    }

    suspend fun fetchRecentMessages(chatId: Long, maxMessages: Int = 20): Result<List<String>> =
        withContext(Dispatchers.IO) {
            if (_state.value.status != TdlibAuthStatus.READY) {
                return@withContext Result.failure(IllegalStateException("Сессия TDLib не активна"))
            }
            runCatching {
                val collected = linkedSetOf<String>()
                var fromMsgId = 0L
                // Up to 3 pages because TDLib's first GetChatHistory call often returns only 1 cached message
                repeat(3) {
                    if (collected.size >= maxMessages) return@repeat
                    val obj = sendAsync(TdApi.GetChatHistory(chatId, fromMsgId, 0, maxMessages, false))
                    val msgs = (obj as? TdApi.Messages)?.messages ?: return@repeat
                    if (msgs.isEmpty()) return@repeat
                    for (m in msgs) {
                        val txt = extractMessageText(m)
                        if (txt.length >= 6) {
                            collected.add(txt.take(1200))
                        }
                        fromMsgId = m.id
                    }
                }
                collected.take(maxMessages)
            }
        }

    suspend fun inspectInviteLink(inviteLink: String): Result<Pair<String, List<String>>> =
        withContext(Dispatchers.IO) {
            if (_state.value.status != TdlibAuthStatus.READY) {
                return@withContext Result.failure(IllegalStateException("Сессия TDLib не активна"))
            }
            runCatching {
                val res = sendAsync(TdApi.CheckChatInviteLink(inviteLink.trim()))
                if (res is TdApi.Error) {
                    throw IllegalStateException("Telegram: ${res.message}")
                }
                val info = res as? TdApi.ChatInviteLinkInfo
                    ?: throw IllegalStateException("Не удалось получить данные приглашения")

                val title = info.title.ifBlank { "Приватный канал" }
                // If user is already a member of this private channel, pull real messages directly!
                if (info.chatId != 0L) {
                    val msgs = fetchRecentMessages(info.chatId, 20).getOrDefault(emptyList())
                    if (msgs.isNotEmpty()) {
                        return@runCatching "$title (TDLib Live)" to msgs
                    }
                }
                val summary = buildString {
                    append("Приватный канал: ").append(title)
                    append("\nУчастников: ").append(info.memberCount)
                    if (!info.description.isNullOrBlank()) {
                        append("\nОписание: ").append(info.description)
                    }
                    append("\nПриглашение: ").append(inviteLink.trim())
                }
                "$title (TDLib Invite)" to listOf(summary)
            }
        }

    private fun extractMessageText(message: TdApi.Message): String {
        val formatted: TdApi.FormattedText? = when (val content = message.content) {
            is TdApi.MessageText -> content.text
            is TdApi.MessagePhoto -> content.caption
            is TdApi.MessageVideo -> content.caption
            is TdApi.MessageDocument -> content.caption
            else -> null
        }
        if (formatted == null) return ""
        val base = formatted.text?.trim().orEmpty()
        val embeddedUrls = formatted.entities
            ?.mapNotNull { entity -> (entity.type as? TdApi.TextEntityTypeTextUrl)?.url }
            ?.distinct()
            .orEmpty()
        return if (embeddedUrls.isNotEmpty()) {
            "$base\nСсылки: ${embeddedUrls.joinToString(" ")}"
        } else {
            base
        }.trim()
    }

    private suspend fun sendAsync(function: TdApi.Function<*>): TdApi.Object? {
        val c = client ?: return null
        return suspendCancellableCoroutine { cont ->
            c.send(function) { result ->
                if (cont.isActive) {
                    cont.resume(result)
                }
            }
        }
    }

    companion object {
        private const val TAG = "SentraTdlib"
    }
}

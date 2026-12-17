package com.globalguard.ai.data

import com.globalguard.ai.BuildConfig
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.RequestBody
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.Multipart
import retrofit2.http.POST
import retrofit2.http.Part
import retrofit2.http.Path
import retrofit2.http.Query
import java.util.concurrent.TimeUnit

interface GlobalGuardApi {

    @GET("v1/mobile/rules-sync")
    suspend fun syncRules(): RulesSyncResponse

    @POST("v1/mobile/check-url")
    suspend fun checkUrl(@Body request: MobileCheckUrlRequest): MobileCheckUrlResponse

    @POST("v1/mobile/check-sms")
    suspend fun checkSms(@Body request: MobileSmsCheckRequest): MobileSmsCheckResponse

    @POST("v1/mobile/report")
    suspend fun reportThreat(@Body request: MobileReportRequest): MobileReportResponse

    @POST("v1/family/pair")
    suspend fun pairFamilyShield(@Body request: FamilyPairRequest): FamilyPairResponse

    @POST("v1/family/alert")
    suspend fun sendFamilyAlert(@Body request: FamilyAlertRequest): MobileReportResponse

    @POST("v1/telegram/analyze-channel")
    suspend fun analyzeTelegramChannel(@Body request: TelegramChannelRequest): TelegramCheckResponse

    @POST("v1/telegram/analyze-messages")
    suspend fun analyzeTelegramMessages(@Body request: TelegramMessagesRequest): TelegramCheckResponse

    @Multipart
    @POST("v1/telegram/analyze-screenshot")
    suspend fun analyzeTelegramScreenshot(
        @Part file: MultipartBody.Part,
        @Part("caption") caption: RequestBody
    ): TelegramCheckResponse

    @GET("v1/telegram/history")
    suspend fun getTelegramHistory(@Query("limit") limit: Int = 20): List<TelegramCheckResponse>

    @GET("v1/map/hazards")
    suspend fun getHazardZones(@Query("category") category: String? = null): HazardListResponse

    @POST("v1/map/hazards")
    suspend fun createHazardZone(@Body request: HazardZoneCreateRequest): HazardZoneItem

    @POST("v1/map/hazards/{id}/confirm")
    suspend fun confirmHazardZone(@Path("id") id: Int): MobileReportResponse

    @POST("v1/assistant/kz-fraud")
    suspend fun askKzFraudAssistant(@Body request: KzFraudAssistantRequest): KzFraudAssistantResponse
}

object ApiClient {
    private val okHttpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(25, TimeUnit.SECONDS)
            .writeTimeout(25, TimeUnit.SECONDS)
            .build()
    }

    val api: GlobalGuardApi by lazy {
        Retrofit.Builder()
            .baseUrl(BuildConfig.API_BASE_URL)
            .client(okHttpClient)
            .addConverterFactory(GsonConverterFactory.create())
            .build()
            .create(GlobalGuardApi::class.java)
    }
}

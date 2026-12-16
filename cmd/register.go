package cmd

import (
	"encoding/base64"
	"fmt"
	"log"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/config"
	"github.com/Diniboy1123/usque/internal"
	"github.com/spf13/cobra"
)

var registerCmd = &cobra.Command{
	Use:   "register",
	Short: "Register a new client and enroll a device key",
	Long: "Registers a new account and enrolls a device key. Also makes sure that it switches to" +
		" MASQUE mode. Saves the config to a file.",
	Run: func(cmd *cobra.Command, args []string) {
		yes, err := cmd.Flags().GetBool("yes")
		if err != nil {
			log.Fatalf("Failed to get yes flag: %v", err)
		}

		if config.ConfigLoaded && !yes {
			if !isInteractiveStdin() {
				log.Fatalf("Config already exists; pass --yes/-y to overwrite it non-interactively")
			}
			fmt.Printf("You already have a config. Do you want to overwrite it? (y/n) ")
			var response string
			if _, err := fmt.Scanln(&response); err != nil {
				log.Fatalf("Failed to read response: %v", err)
			}
			if response != "y" && response != "Y" {
				return
			}
		}

		configPath, err := cmd.Flags().GetString("config")
		if err != nil {
			log.Fatalf("Failed to get config path: %v", err)
		}
		if configPath == "" {
			log.Fatalf("Config path is required")
		}

		deviceName, err := cmd.Flags().GetString("name")
		if err != nil {
			log.Fatalf("Failed to get device name: %v", err)
		}

		locale, err := cmd.Flags().GetString("locale")
		if err != nil {
			log.Fatalf("Failed to get locale: %v", err)
		}

		model, err := cmd.Flags().GetString("model")
		if err != nil {
			log.Fatalf("Failed to get model: %v", err)
		}

		jwt, err := cmd.Flags().GetString("jwt")
		if err != nil {
			log.Fatalf("Failed to get jwt: %v", err)
		}

		if jwt != "" {
			log.Printf("Registering with locale %s and model %s using jwt authentication", locale, model)
		} else {
			log.Printf("Registering with locale %s and model %s", locale, model)
		}

		acceptTos, err := cmd.Flags().GetBool("accept-tos")
		if err != nil {
			log.Fatalf("Failed to get accept-tos flag: %v", err)
		}

		keyTypeName, err := cmd.Flags().GetString("key-type")
		if err != nil {
			log.Fatalf("Failed to get key-type: %v", err)
		}
		keyType, err := internal.LookupKeyType(keyTypeName)
		if err != nil {
			log.Fatalf("%v", err)
		}
		keyType.WarnIfUnofficial()

		accountData, err := api.Register(model, locale, jwt, acceptTos)
		if err != nil {
			log.Fatalf("Failed to register: %v", err)
		}

		privKey, pubKey, err := internal.GenerateEcKeyPairFor(keyType.Name)
		if err != nil {
			log.Fatalf("Failed to generate key pair: %v", err)
		}

		log.Printf("Enrolling device key...")

		updatedAccountData, err := api.EnrollKey(accountData.ID, accountData.Token, pubKey, deviceName)
		if err != nil {
			log.Fatalf("Failed to enroll key: %v", err)
		}

		if len(updatedAccountData.Config.Peers) == 0 {
			log.Fatalf("Failed to enroll key: enrollment response missing peer configuration")
		}

		endpointV4, err := parseEndpointHost(updatedAccountData.Config.Peers[0].Endpoint.V4)
		if err != nil {
			log.Fatalf("Failed to parse IPv4 endpoint from response: %v", err)
		}
		endpointV6, err := parseEndpointHost(updatedAccountData.Config.Peers[0].Endpoint.V6)
		if err != nil {
			log.Fatalf("Failed to parse IPv6 endpoint from response: %v", err)
		}

		log.Printf("Successful registration. Saving config...")

		config.AppConfig = config.Config{
			PrivateKey:     base64.StdEncoding.EncodeToString(privKey),
			EndpointV4:     endpointV4,
			EndpointV6:     endpointV6,
			EndpointH2V4:   config.DefaultEndpointH2V4,
			EndpointH2V6:   config.DefaultEndpointH2V6,
			EndpointPubKey: updatedAccountData.Config.Peers[0].PublicKey,
			ID:             updatedAccountData.ID,
			AccessToken:    accountData.Token,
			IPv4:           updatedAccountData.Config.Interface.Addresses.V4,
			IPv6:           updatedAccountData.Config.Interface.Addresses.V6,
		}

		if err := config.AppConfig.SaveConfig(configPath); err != nil {
			log.Fatalf("Failed to save config: %v", err)
		}

		log.Printf("Config saved to %s", configPath)
	},
}

func init() {
	registerCmd.Flags().StringP("locale", "l", internal.DefaultLocale, "locale")
	registerCmd.Flags().StringP("model", "m", internal.DefaultModel, "model")
	registerCmd.Flags().StringP("name", "n", "", "device name")
	registerCmd.Flags().String("key-type", internal.DefaultKeyType, "device key type ("+internal.KeyTypeNames()+"), anything but the default is usque only, see README")
	registerCmd.Flags().String("jwt", "", "team token")
	registerCmd.Flags().BoolP("accept-tos", "a", false, "accept Cloudflare TOS (not interactive setup)")
	registerCmd.Flags().BoolP("yes", "y", false, "overwrite existing config without prompting")
	rootCmd.AddCommand(registerCmd)
}

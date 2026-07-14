// Command subscribe is a minimal PushFlo subscriber.
//
//	PUSHFLO_PUBLISH_KEY=pub_xxx go run ./examples/subscribe orders-user-123
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"

	pushflo "github.com/PushFlo/pushflo-go"
)

func main() {
	key := os.Getenv("PUSHFLO_PUBLISH_KEY")
	if key == "" {
		log.Fatal("set PUSHFLO_PUBLISH_KEY")
	}
	channel := "notifications"
	if len(os.Args) > 1 {
		channel = os.Args[1]
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	client, err := pushflo.NewClient(ctx, pushflo.ClientOptions{
		PublishKey: key,
		Debug:      true,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Destroy()

	client.OnConnectionChange(func(s pushflo.ConnectionState) {
		fmt.Println("connection:", s)
	})

	if err := client.Connect(ctx); err != nil {
		log.Fatal(err)
	}

	_, err = client.Subscribe(channel, pushflo.SubscriptionHandlers{
		OnSubscribed: func() { fmt.Println("subscribed to", channel) },
		OnMessage: func(m pushflo.Message) {
			fmt.Printf("[%s] %s: %s\n", m.EventType, m.Channel, string(m.Content))
		},
		OnError: func(err error) { fmt.Println("sub error:", err) },
	})
	if err != nil {
		log.Fatal(err)
	}

	<-ctx.Done()
	fmt.Println("shutting down")
}
